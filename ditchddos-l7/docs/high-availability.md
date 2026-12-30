# High availability

Two ways to keep sites reachable when a node fails or is updated:

| | Shared address (VRRP) | Anycast (BGP) |
|---|---|---|
| For | Two or more nodes on one network segment | Owners of an AS number and a network of their own |
| How | [keepalived](https://keepalived.org) moves the address to a working node | Every node announces the same network; routers send visitors to one that works |
| Needs | `keepalived`, a network that lets an address move | A BGP session, a /24 (IPv4) or /48 (IPv6) or larger, valid IRR and ROA records |
| Takeover in the [lab](load-tests.md#attack-response-in-a-bgp-lab) | about 3 seconds | under a second after a stop or crash; a node that hangs takes the BGP hold time |

Neither makes a node stronger. An attack that fills the link of one node can follow the address to the
next one; that takes the provider's help, see [attack response](attack-response.md).

`ha` belongs to one node: it is never pushed to others. Set it in each node's own `config.json`, then
run `sudo ditchddos reload`.

## Before you start

- **The same sites on every node.** Use a [cluster](cluster.md). It also gives every node the same
  `server_secret_key`, without which visitors have to solve a challenge again after a takeover, and the
  same certificates.
- **Listeners on all addresses**, `0.0.0.0` or `[::]`, which is the default. A listener bound to the
  shared address does not start on a node that does not hold it.
- **Backends that every node reaches**, and that accept the addresses of all of them.

What moves is the address, not the connections. Downloads, WebSockets and streams that were open on the
failed node break and have to be opened again. Rate limits, the cache and bans are each node's own
([shared bans](attack-response.md#bans-shared-in-the-cluster) are passed on).

## A shared address

On the first node:

```json
"ha": {
  "vrrp": {
    "addresses": ["203.0.113.10/24", "2001:db8::10/64"],
    "interface": "eth0",
    "router_id": 51,
    "priority": 150,
    "source": "203.0.113.11",
    "peers": ["203.0.113.12"]
  }
}
```

The second one has `priority` 100 and `source` and `peers` the other way round. Addresses, their order
and `router_id` are the same on both.

| Key | Meaning |
|---|---|
| `addresses` | What visitors use and DNS points at, with the prefix length of the network |
| `interface` | The interface they are put on |
| `router_id` | 1 to 255. No other VRRP group on that network may use it |
| `priority` | 1 to 254. The working node with the highest one takes the addresses |
| `source`, `peers` | This node's own address and those of the other nodes |
| `preempt` | `false`. With `true` the node with the higher priority takes the addresses back as soon as it works, which breaks open connections a second time |

Then on each node:

```sh
sudo apt install keepalived
sudo sh -c 'ditchddos ha keepalived > /etc/keepalived/keepalived.conf'   # replaces what is there
sudo systemctl enable --now keepalived
sudo journalctl -u keepalived -n 30
```

Keepalived asks `ditchddos ha check` every second. After three failures it gives the addresses up and
another node takes them.

**Read that log once.** Keepalived runs the check only when nobody but root can change the program and
every directory above it. Otherwise it logs `Disabling track script ditchddos due to insecure` and goes
on without the check, and a node that fails then keeps the address. `ha keepalived` warns when it finds
such a path. Afterwards, try it: `sudo ditchddos ha drain` on the node that holds the address.

### What can go wrong

- **Many hosting and cloud networks do not let an address move this way.** They filter VRRP, ignore
  gratuitous ARP or tie each address to one server. Ask for a "failover IP" or "floating IP"; it is
  usually moved by an API call instead, which keepalived's `notify_master` script can make. DitchDDoS does not do
  that for you.
- **Both nodes hold the address** when they work but cannot hear each other. Visitors then reach
  either of them. A firewall between them has to pass IP protocol 112. The node's own XDP firewall passes
  it from `ha.vrrp.peers`; nftables, ufw and the provider's firewall need a rule.
- **No node holds the address** when the check fails on all of them, for example after all were drained.
- **VRRP has no protection of its own.** Whoever can send packets on that network can take the address
  over. Keep the nodes on a network you control.
- The check asks whether DitchDDoS runs and is not drained. A backend that is down does not move
  the address, since the other node would find it down as well.
- When keepalived itself dies, the kernel may keep the address while the other node takes it too. Let
  systemd restart it.

The panel shows under **Clusters** which node holds what, and warns when none or several do. The event
`ha_changed` sends that to notification channels that list it. The panel asks every few seconds, so a
short change can go unnoticed; it cannot tell you while its own node is the one that is down.

## Anycast

```json
"defense": {
  "upstream": {
    "bgp": {
      "local_as": 64512,
      "router_id": "192.0.2.2",
      "hold_time_secs": 9,
      "peers": [{ "address": "192.0.2.1", "remote_as": 64496, "password": "…" }]
    }
  }
},
"ha": {
  "anycast": {
    "networks": ["203.0.113.0/24", "2001:db8:10::/48"],
    "next_hop_v6": "2001:db8:ff::2"
  }
}
```

The session is the one [attack response](attack-response.md#bgp) describes; it is opened for
`ha.anycast` even while `defense.upstream.mode` is `off`. `next_hop_v4` defaults to `router_id`.

The node withdraws its networks when it is drained and two seconds before a clean stop, so an update
of one node loses no new visitors. When it dies, the session ends and the routes with it. A node that hangs
without closing the session keeps them until `hold_time_secs` is over.

The node must also accept packets for the network, which no configuration of DitchDDoS sets:

```sh
sudo ip route add local 203.0.113.0/24 dev lo
sudo ip -6 route add local 2001:db8:10::/48 dev lo
```

Make that permanent in your network configuration.

### What can go wrong

- **Announce only what is yours.** A network you may not announce is a hijack, whatever the intent. The
  other side should have a filter for exactly your networks; have your own router filter as well. The node
  refuses networks wider than /8 and /19 (IPv6) and checks nothing else.
- Networks smaller than /24 and /48 are not accepted across the internet. They work inside your
  own network.
- With one node, stopping it takes the whole network offline, mail and everything else in it
  included.
- Routers choose by their own rules, not by distance or load. Balance with your provider's communities.
- **A change of routes moves visitors in the middle of a connection**, which breaks it. That is rare
  with stable routes, but long downloads and WebSockets notice.
- Peers that dampen flapping routes ignore a network that came and went a few times, for up to an hour.
- ACME's HTTP check can reach a different node than the one that asked. Use a cluster, whose nodes
  share certificates, and let the panel renew them.
- A blackhole of [attack response](attack-response.md#bgp) for an address in the network is announced by
  the node that asks for it, to its own peers. The provider may apply it everywhere.

## Commands

| Command | What it does |
|---|---|
| `ditchddos ha status` | Whether the node takes traffic, which addresses it holds, what it announces |
| `sudo ditchddos ha drain` | Takes the node out of service: addresses go to another node, networks are withdrawn. It stays so across restarts |
| `sudo ditchddos ha resume` | Puts it back |
| `ditchddos ha check` | Exit code 0 when the node works and is not drained, for keepalived or a load balancer |
| `ditchddos ha keepalived` | Prints keepalived's configuration |

To update without a gap: `drain`, wait until `status` shows the address elsewhere, update, `resume`, then
the next node.

## What was tested

Both ways run in `tests/deploy/bgp-lab.sh` (scenarios `vrrp` and `anycast`) on virtual machines, with
keepalived 2.4, BIRD 3 and addresses reserved for documentation. They were not tested with a real AS, on the
internet's routes, or on a hosting provider's network. Try a takeover there before you rely on it.
