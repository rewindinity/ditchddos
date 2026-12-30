# Load tests

How the load and stress tests run, and the results of past runs.

Back to the [ditchddos-l7 README](../README.md).

## Capacity: what a host can absorb

DitchDDoS filters traffic that has already reached your machine. It is not a scrubbing network, and
two limits decide how large an attack it can absorb.

**The uplink comes first.** XDP drops packets in the network driver, after they have crossed your
provider's network and your port. A VPS with a 1 Gbps port cannot be saved by any filter on the VPS
from a 100 Gbps flood, or even a 2 Gbps one: the link is full before a single packet reaches XDP, and
legitimate visitors are lost in the queue upstream. Many providers also null-route an address under
a large attack, which takes it offline regardless of what runs on it. Against volumetric floods
larger than your port you need protection upstream: the provider's own DDoS filtering, a scrubbing
service, or a proxy network in front of the origin. DitchDDoS then handles what gets through.

**The machine sets the rest.** Everything below the link's capacity is limited by the host:

- XDP throughput scales with CPU cores and the NIC. Native mode in the driver handles millions of
  packets a second per core on real hardware (about 4.5 Mpps dropped on 4 vCPUs in our veth test);
  generic mode, which many virtual NICs fall back to, costs several times more per packet. For
  scale, a 1 Gbps link carries up to about 1.49 Mpps of minimum-size packets, a 10 Gbps link about
  14.9 Mpps. `ditchddos-xdp status` shows which mode each interface runs in.
- L7 work (TLS handshakes, HTTP/2 and HTTP/3 parsing, challenges, compression) is CPU-bound, and a
  shared-vCPU VPS loses capacity to steal time exactly when neighbours are busy. RAM bounds the
  connection tables, caches and IP sets.
- The [baseline below](#load-test-baseline) shows what a 4-vCPU, 4 GiB
  guest held in our runs; measure your own host with `tests/deploy/stress-test.sh`
  before relying on a number.

Where it shines: HTTP floods, bots and scrapers, slow-connection attacks, protocol abuse, SYN, ACK,
UDP and ICMP floods, reflection and scanning, as long as their volume fits the link and the CPU.

## Load test baseline

`tests/deploy/load-test.sh` boots two KVM guests from this host's kernel and root file system, joined
by a private virtual link: a target installed with `make install` and run by systemd, with XDP on
the link, and an attacker. It needs `/dev/kvm` and `hping3`, and no root. `tests/deploy/vm-systemd.sh`
uses the same guests to check the installation itself: the units, the account, its capabilities and
its access to the maps. `tests/deploy/install-test.sh` checks `install.sh` without root or KVM, in a
user and mount namespace with stubs for systemd: checksum refusals, install, update
with its backup, rollback after a crash (over a binary that still runs) or a refused configuration,
repair, uninstall and the menu.

`tests/deploy/cloud/run.sh all` runs the release package on the cloud images of Debian 12 and 13 and
Ubuntu 22.04 and 24.04 under KVM, with systemd, cloud-init and a virtio NIC whose network looks
public, so nothing trusts this host as private space: `install.sh` with the release package, the
unattended and the browser setup (Chromium and Firefox through Playwright, every panel view, CSP
violations and failed requests counted), XDP on the only NIC with SSH over it, a lock-out by a WAF
ban rescued with `ditchddos-off` on the serial console, a reboot during the bypass, a BPF object the
kernel refuses, an update from `OLD_PACKAGE` or `OLD_REF`, a refused update, repair and uninstall.
`run.sh vps-nic on|off` runs QEMU in a privileged docker container on a tap NIC with vhost-net,
where the host's offloads reach the guest as on a VPS; `off` is a host the guest cannot turn them off
on, where virtio_net refuses native XDP and the loader falls back to generic mode.

`tests/deploy/stress-test.sh` is the acceptance run for a release: the same two guests, with
`stresskit` (`examples/stresskit.rs`: slow attacks, HTTP/2 frame abuse, QUIC and HTTP/3 floods, a
browser-like botnet) and hping3 on the attacker, and a legitimate visitor probing over HTTP/1.1,
HTTPS and HTTP/3, each from an address of its own. About 30 phases run in about 35 minutes, each
from no bans and no Under Attack switch; `START_AT=<phase>` resumes at a phase, and `KERNEL=` and
`MODULES=` boot a distro kernel. `stress-summary.py` prints the table and fails the run when a
probe falls under 99 % in an L7 phase, a slow or idle connection outlives its limit by more than 5
seconds, the botnet phase does not switch Under Attack on within `start_after_secs` + 5 seconds, an
ICMP or XMAS flood is not dropped above 95 %, the target restarts or panics, or RSS does not come
back within twice its idle level a minute after the HTTP/2 and HTTP/3 floods.
`tests/deploy/xdp-pps.sh` measures XDP alone, with pktgen over a four-queue veth inside one guest.

The private link between the guests carries about 260k packets a second, so a flood at full rate
measures the link, not the target: XDP's own rate is what `xdp-pps.sh` reports (about 4.5 Mpps
dropped on 4 vCPUs).

## Destination counting

What [carpet bombing detection](attack-response.md#carpet-bombing) costs XDP, 2026-12-30:
`tests/deploy/xdp-pps.sh` in one KVM guest with 4 vCPUs, 64-byte frames to one address, native XDP on
veth, two runs of 5 seconds each.

| | Off | On |
|---|---|---|
| Passed | 2.26 Mpps | 2.19 Mpps |
| Dropped by a prefix ban | 4.68 Mpps | 4.40 Mpps |

An attack on thousands of addresses misses the CPU's caches more often, which this does not show.

## Attack response in a BGP lab

`tests/deploy/bgp-lab.sh` tests the [attack response](attack-response.md) without a real AS. One KVM
guest without a network card holds an attacker, visitors, the provider's router and a node as network
namespaces, joined by a 100 Mbit/s link that the attacks fill. The router runs BIRD or GoBGP. All
addresses and AS numbers are reserved: `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`,
`198.18.0.0/15`, `2001:db8::/32`, AS 64496–64511, 64512–65534 and from 4200000000.

```sh
BIRD_DIR=/usr/sbin GOBGP_DIR=~/gobgp KEEPALIVED_DIR=/usr/sbin tests/deploy/bgp-lab.sh
ONLY=flowspec,failures tests/deploy/bgp-lab.sh
```

| Scenario | Checks |
|---|---|
| `flowspec` | Carpet bombing over IPv4 and IPv6 fills the link; the rule goes out and visitors get through again |
| `blackhole` | One attacked address is given up, the others stay reachable, and it comes back by itself |
| `failures` | Suggest-only mode, a restarted, killed and hung router, a clean stop |
| `http` | A provider's HTTP API that fails first |
| `gobgp` | 32-bit AS numbers, blackhole and FlowSpec over IPv4 and IPv6 with GoBGP |
| `shared_bans` | A ban travels between nodes, protected addresses and the limit hold |
| `anycast` | Networks are announced, and withdrawn by a drain, a clean stop and a crash |
| `vrrp` | Two nodes with closed XDP firewalls share an address through keepalived: a crash, a drain, a cut cable |
| `mixed` | Visitors during a SYN, UDP and HTTP flood at once |

BIRD has no FlowSpec datapath on Linux, so the lab turns the rules it received into nftables rules.
Without `GOBGP_DIR` or `KEEPALIVED_DIR` those scenarios are skipped. On 2026-12-30 a shared address answered
again 2.9 s after a crash, 3.0 s after a drain and 3.6 s after a cut cable.
A provider's hardware, its limits on rules and its reaction time remain to be tested with the provider.

## Stress acceptance, 2026-11-24

`stress-test.sh` on an AMD Ryzen 9 7900X host, kernel 7.3, QEMU 11.1 and a release build; the target
has 4 vCPUs and 4 GiB. 29 of its 31 criteria passed. The two that did not: RSS stayed at 401 MB a
minute after the HTTP/2 and HTTP/3 floods, against 106 MB idle (plan.md S8), and fresh HTTPS
connections failed for about 15 seconds after the restart in `reload-under-load`, while the SYN
proxy answered no SYNs (plan.md S13). Both are fixed since. The stopping process waited for its
blocking tasks before it exited, so for that time no node listened; in a re-run on 2026-11-25 an
incident's packet capture held it for almost a minute. Captures now stop on shutdown and the process
exits 3 seconds after draining, which leaves about one second with no listener in
`reload-under-load`. Memory stayed because mimalloc kept it (see the memory note under
[Configuration reference](configuration.md)). The packet floods are capped by the link,
about 260k packets a second, and the probes suffer where a flood fills it. In `syn-closed-port` the
kernel also answers every SYN with a reset, which the port firewall (plan.md N1) is to drop;
`multi-vector` sends four floods at once.

| Phase | Packets in/s | XDP drops/s | L7 CPU | L7 RSS | Probes OK (HTTP / HTTPS / HTTP/3) |
| --- | --- | --- | --- | --- | --- |
| idle | 95 | 0 | 1% | 106 MB | 124/124 / 124/124 / 124/124 |
| slowloris | 2,617 | 0 | 2% | 227 MB | 125/125 / 124/124 / 125/125 |
| idle-tls | 3,407 | 0 | 8% | 252 MB | 124/124 / 119/119 / 125/125 |
| idle-tcp-one-source | 2,170 | 2,075 | 1% | 229 MB | 125/125 / 124/124 / 125/125 |
| slow-body | 3,136 | 0 | 3% | 226 MB | 125/125 / 124/124 / 125/125 |
| slow-read | 334 | 0 | 1% | 370 MB | 298/298 / 298/298 / 298/298 |
| h2-rapid-reset | 34,130 | 919 | 30% | 195 MB | 124/124 / 119/119 / 124/124 |
| h2-continuation | 148,092 | 0 | 89% | 213 MB | 96/96 / 88/89 / 123/123 |
| h2-ping | 135,572 | 0 | 106% | 240 MB | 102/102 / 89/89 / 123/123 |
| h2-settings | 130,070 | 0 | 106% | 271 MB | 106/106 / 89/89 / 123/123 |
| h2-capacity | 75,404 | 0 | 341% | 300 MB | 120/120 / 103/103 / 119/119 |
| h3-capacity | 92,189 | 0 | 322% | 330 MB | 118/118 / 122/122 / 122/122 |
| quic-handshake-flood | 29,778 | 164 | 141% | 393 MB | 124/124 / 124/124 / 123/123 |
| ack-flood | 263,352 | 263,297 | 1% | 398 MB | 67/68 / 59/60 / 93/93 |
| rst-flood | 270,055 | 0 | 1% | 401 MB | 51/54 / 40/42 / 54/56 |
| xmas-flood | 264,523 | 264,484 | 1% | 411 MB | 49/50 / 59/59 / 81/82 |
| icmp-flood | 257,202 | 255,182 | 1% | 420 MB | 57/58 / 62/62 / 82/82 |
| fragment-flood | 269,162 | 1 | 1% | 427 MB | 44/45 / 29/32 / 63/66 |
| syn-closed-port | 136,900 | 0 | 0% | 437 MB | 1/13 / 1/13 / 1/13 |
| udp-one-source-ports | 263,553 | 263,508 | 1% | 436 MB | 48/48 / 44/45 / 75/77 |
| ack-one-source | 267,254 | 267,197 | 1% | 440 MB | 64/67 / 74/74 / 114/114 |
| multi-vector | 159,247 | 81,681 | 1% | 430 MB | 1/13 / 1/13 / 1/13 |
| botnet-cache-bust | 138,043 | 0 | 128% | 422 MB | 452/452 / 436/436 / 493/493 |
| botnet-https | 115,443 | 0 | 193% | 442 MB | 293/293 / 301/303 / 368/368 |
| origin-down | 88,156 | 0 | 155% | 434 MB | 124/124 / 123/123 / 124/124 |
| reload-under-load | 91,532 | 0 | restart | 436 MB | 108/108 / 110/238 / 124/125 |
| soak | 8,706 | 0 | 25% | 203 MB | 1491/1491 / 1488/1488 / 1491/1491 |

## 6.18

Recorded on 2026-11-05 with an AMD Ryzen 9 7900X host, kernel 7.2.14, QEMU 11.1.3 and a release
build. The target has 4 vCPUs and 2 GiB; `e2e.test` keeps the default protection (CLI tools let
through, since the generator is one), and `bench.test`, on the same node, has every limit off to
measure capacity. Both serve a 2.7 KiB static page. Each phase lasts 20 seconds, and the rates are
taken from its middle. The probe is a legitimate client making five requests a second on fresh
connections from an address of its own, during the floods that name it.

| Phase                | Attacker                                                                                  | Packets in/s | XDP drops/s | Target CPU | softirq | L7 CPU | L7 RSS | Bans | Probe                   |
| -------------------- | ----------------------------------------------------------------------------------------- | ------------ | ----------- | ---------- | ------- | ------ | ------ | ---- | ----------------------- |
| idle                 |                                                                                           | 0            | 0           | 1%         | 0%      | 0%     | 19 MB  | 0    |                         |
| http-capacity        | 33,548 req/s, p50 5.74 ms, p99 15.82 ms, errors 0 (200: 678,003)                          | 69,886       | 0           | 93%        | 6%      | 340%   | 40 MB  | 0    |                         |
| https-capacity       | 32,091 req/s, p50 6.87 ms, p99 15.16 ms, errors 0 (200: 648,732)                          | 66,871       | 0           | 90%        | 6%      | 332%   | 48 MB  | 0    |                         |
| tls-handshake        | 17,082 handshakes/s, p50 3.16 ms, p99 212.73 ms, errors 64 (362,075)                      | 146,244      | 0           | 80%        | 14%     | 263%   | 48 MB  | 0    |                         |
| http-flood           | 3,615 req/s, p50 1.21 ms, p99 12.65 ms, errors 2,560 (200: 25,400, 307: 50,800, 429: 289) | 472          | 436         | 1%         | 0%      | 0%     | 46 MB  | 254  | 99/99 ok, p50 0.49 ms   |
| syn-flood            | 305,803 packets/s sent                                                                    | 140,605      | 1           | 16%        | 14%     | 0%     | 46 MB  | 254  | 3/12 ok, p50 2.54 ms    |
| syn-flood-paced      | 54,119 packets/s sent                                                                     | 54,774       | 4           | 9%         | 7%      | 0%     | 45 MB  | 254  | 100/100 ok, p50 0.47 ms |
| syn-flood-one-source | 308,040 packets/s sent                                                                    | 267,024      | 266,729     | 7%         | 4%      | 0%     | 45 MB  | 254  | 30/31 ok, p50 4.84 ms   |
| udp-amplification    | 296,301 packets/s sent                                                                    | 259,776      | 255,847     | 7%         | 4%      | 0%     | 45 MB  | 254  | 11/15 ok, p50 34.90 ms  |
| udp-443              | 283,856 packets/s sent                                                                    | 263,739      | 121         | 34%        | 18%     | 61%    | 47 MB  | 254  | 33/36 ok, p50 5.20 ms   |

Target CPU and softirq are shares of all four vCPUs; L7 CPU is a share of one.

- **Capacity:** about 33,000 requests a second over HTTP and 32,000 over HTTPS with keep-alive, and
  17,000 full TLS handshakes a second, with L7 using about 3.3 of the 4 vCPUs. L7 stays under 50 MB.
- **HTTP flood from 254 addresses:** in its first seconds the flood got 25,400 pages, then 50,800
  challenge redirects and 289 refusals, as each source passed the soft and then the hard limit. All
  254 were then banned at L3, so for the rest of the phase only their retransmitted SYNs arrive and
  XDP drops them. The probe never noticed.
- **Single-source SYN flood and UDP reflection:** dropped at XDP, about 265,000 packets a second for
  under 8% CPU.
- **SYN flood from random sources:** XDP cannot tell these SYNs from real ones, so they go to the
  kernel's SYN cookies. At 54,000 packets a second that costs 9% CPU and the probe is unaffected. At
  full rate, the replies saturate the virtual link, which then loses about half of everything in both
  directions, the probe's packets included, while the target still has 84% of its CPU idle. On real
  hardware that limit is the uplink, and a flood of this kind needs upstream filtering.
- **UDP garbage to 443:** these are not QUIC Initials, so they reach quinn, which discards them for
  about 60% of one core.

The virtual link is one QEMU thread per direction and tops out at about 270,000 packets a second,
which caps every packet flood above. Run it with
`tests/deploy/load-test.sh` (about eight minutes; `SECONDS_PER_PHASE` changes the length of a phase).

## Stage 7

Recorded on 2026-11-09, same host and guests, the target with 4 GiB for the feed phase. The phases of
6.18 run as before, now with the SYN proxy on `auto`, QUIC validation on, and the column Stage 7 for
what they add. Three phases are new:

- **http-cache-flood:** 256 connections on one cacheable URL of `cache.test`, a proxy whose origin
  counts the requests that reach it.
- **http-flood-under-attack:** the attacker switches `ua.test` into Under Attack mode through the
  panel and floods it, while the probe is a real Chromium (`browser-probe.mjs`) visiting once a
  second in a fresh browser context; its latency is the time from the request to the page, the
  proof of work included.
- **feed-update:** during a paced SYN flood, the attacker has the target fetch a list of 4.6 million
  addresses (`"layers": ["xdp"]`) from it, which goes through the guards into XDP.

| Phase                   | Attacker                                                                                  | Packets in/s | XDP drops/s | Target CPU | softirq | L7 CPU | L7 RSS | Bans | Probe                   | Stage 7                                                                                   |
| ----------------------- | ----------------------------------------------------------------------------------------- | ------------ | ----------- | ---------- | ------- | ------ | ------ | ---- | ----------------------- | ----------------------------------------------------------------------------------------- |
| idle                    |                                                                                           | 0            | 0           | 2%         | 0%      | 0%     | 22 MB  | 0    |                         |                                                                                           |
| http-capacity           | 30,126 req/s, p50 6.67 ms, p99 17.01 ms, errors 0 (200: 608,019)                          | 62,333       | 0           | 90%        | 6%      | 325%   | 45 MB  | 0    |                         | SYN proxy: 31 SYN-ACKs/s, 0 over budget/s                                                 |
| https-capacity          | 29,046 req/s, p50 7.39 ms, p99 16.93 ms, errors 0 (200: 587,179)                          | 59,618       | 0           | 89%        | 6%      | 322%   | 51 MB  | 0    |                         | SYN proxy: 30 SYN-ACKs/s, 0 over budget/s                                                 |
| tls-handshake           | 15,908 handshakes/s, p50 3.38 ms, p99 214.29 ms, errors 22 (343,121)                      | 139,157      | 0           | 85%        | 15%     | 272%   | 51 MB  | 0    |                         |                                                                                           |
| http-flood              | 3,555 req/s, p50 1.42 ms, p99 15.85 ms, errors 2,560 (200: 25,400, 307: 50,800, 429: 285) | 456          | 420         | 2%         | 0%      | 1%     | 50 MB  | 254  | 99/99 ok, p50 0.50 ms   |                                                                                           |
| syn-flood               | 307,337 packets/s sent                                                                    | 139,216      | 29,759      | 13%        | 9%      | 1%     | 50 MB  | 254  | 2/11 ok, p50 0.63 ms    | SYN proxy: 108,208 SYN-ACKs/s, 29,720 over budget/s                                       |
| syn-flood-paced         | 54,056 packets/s sent                                                                     | 54,685       | 15          | 8%         | 5%      | 1%     | 50 MB  | 254  | 100/100 ok, p50 0.55 ms | SYN proxy: 53,477 SYN-ACKs/s, 0 over budget/s                                             |
| syn-flood-one-source    | 303,313 packets/s sent                                                                    | 259,111      | 258,838     | 8%         | 4%      | 1%     | 50 MB  | 254  | 36/36 ok, p50 4.84 ms   | SYN proxy: 137 SYN-ACKs/s, 0 over budget/s                                                |
| udp-amplification       | 304,457 packets/s sent                                                                    | 251,724      | 246,146     | 8%         | 4%      | 0%     | 50 MB  | 254  | 5/12 ok, p50 105.60 ms  |                                                                                           |
| udp-443                 | 306,740 packets/s sent                                                                    | 259,570      | 256,408     | 8%         | 4%      | 3%     | 50 MB  | 254  | 26/28 ok, p50 5.00 ms   |                                                                                           |
| http-cache-flood        | 43,841 req/s, p50 1.12 ms, p99 208.39 ms, errors 120 (200: 907,520)                       | 95,201       | 22          | 42%        | 11%     | 110%   | 50 MB  | 254  | 88/88 ok, p50 1.28 ms   | 1 origin request                                                                          |
| http-flood-under-attack | 1,804 req/s, p50 1.06 ms, p99 2.23 ms, errors 2,560 (307: 38,100, 429: 255)               | 294          | 282         | 2%         | 0%      | 0%     | 51 MB  | 508  | 19/19 ok, p50 412 ms    |                                                                                           |
| feed-update             | 54,141 packets/s sent                                                                     | 54,868       | 80          | 32%        | 6%      | 88%    | 345 MB | 508  | 100/100 ok, p50 0.56 ms | SYN proxy: 54,684 SYN-ACKs/s, 0 over budget/s; update updated, 4,549,384 entries in 2.5 s |

- **SYN flood from random sources:** XDP now answers every SYN with a cookie and caps the replies at
  the default budget of 100,000 a second, dropping the rest (29,700 a second here). The target
  spends 13% of its CPU instead of 16%, and the kernel sees none of these SYNs. The replies still
  fill the virtual link at full rate, so the probe fares no better than before; a budget below what
  the uplink carries (`xdp.synproxy.synack_max_pps`) is what keeps room for real traffic.
- **UDP garbage to 443:** XDP now drops it as packets that carry no connection ID this server
  issued, 256,000 a second, and L7 spends 3% of a core instead of 61%.
- **Cache:** 907,520 answers from one origin request, at 44,000 a second.
- **Under Attack:** every browser visit reached the page, after 412 ms in the middle case, while
  the flood was challenged and its sources banned.
- **Feed update:** 4,549,384 entries fetched, guarded and applied in 2.5 s, with all 100 probe
  requests answered while XDP took the list; L7 peaked at 345 MB.

## The bitwire list

Measured on 2026-11-06, same host, release build, the XDP figures in a KVM guest with 2 vCPUs and
6 GiB. The list was 67.1 MB with 4,666,927 lines (2,956 IPv6), already aggregated: after the guards
it holds 4,663,946 IPv4 and 2,956 IPv6 prefixes, 26 non-global entries having been removed.

| Step                                                      | Time                                    | Memory                    |
| --------------------------------------------------------- | --------------------------------------- | ------------------------- |
| Parse and guard a download                                | 0.3 s                                   |                           |
| First update, from download to reloaded sets              | 1.5 s                                   |                           |
| Update answered `304`, or a download with nothing changed | 6 ms, no reload                         |                           |
| First XDP sync                                            | 4.7 s, 4,666,927 writes                 | kernel slab +569 MiB      |
| Any later sync: walking the live trie                     | 8.4 s, zero writes when unchanged       |                           |
| A 1% change                                               | 9.1 s, 46,669 writes and 46,670 deletes |                           |
| L7 with `"layers": ["xdp"]`, XDP enforcing                |                                         | RSS +12 MB, peak +241 MB  |
| L7 keeping the list in its own table                      |                                         | RSS +104 MB, peak +327 MB |

The peaks come from the sync, which holds the list and the walked trie side by side. The trie walk
needs two system calls per prefix and runs whenever any set reloads, so it bounds how quickly
changes to other sets reach XDP while this list is selected. The map's own `memlock` figure
(142 MiB) undercounts the trie, whose nodes come from the slab.
