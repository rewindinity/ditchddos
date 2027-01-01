# Attack response

What a node does when its own filters are not enough: it watches how full the link is, sees where the
traffic goes, answers an attack step by step, and asks the provider for help. Everything is under
`defense` in `config.json` and on the **Attack response** page of the panel.

A filter on a server only decides about packets that already crossed the link. Once the link is
full, visitors are lost before XDP sees them, and only the provider can help.

| Section | What it does | By default |
|---|---|---|
| `defense.link` | Measures bits, packets and losses of the network interfaces | on, measures only |
| `defense.carpet` | Finds attacks spread over a whole network | off |
| `defense.escalation` | Answers an attack one step at a time | `observe`: notes the steps, changes nothing |
| `defense.upstream` | Asks the provider to drop an attack | `off` |
| `defense.shared_bans` | Passes bans on to the other nodes of a cluster | `off` |

To survive the loss of a node, see [high availability](high-availability.md).

`link` and `upstream` belong to one node and are never pushed to others: set them in each node's own
`config.json`. The rest reaches the nodes of a cluster like other settings (`carpet` and `escalation`
with the scope `under_attack`, `shared_bans` with `bans`).

## Before you turn it on

Requests to the provider change what the internet does with your addresses, and a server cannot undo
every mistake on its own. Read this first:

- **Start with `suggest`.** The node then shows what it would ask for and waits for you. Go to `enforce`
  once the suggestions were right in a few real cases.
- **A blackhole is an outage you choose.** The attacked address goes offline for everyone, often in the
  provider's whole network, so that the others stay reachable. Put addresses that must never go offline in
  `never`: DNS, mail, VPN, the panel, your monitoring.
- **BGP needs an agreement.** Few hosting providers offer a session to customers, and fewer accept
  FlowSpec. Without one, use `http`, or none of this. Ask which communities, how many rules and which
  prefix lengths they accept, and whether rules are filtered at their edge or only on your port: only the
  first keeps your link free.
- **Announce only networks that are yours.** `own_networks` is the only limit the node knows. A
  wrong entry there, passed on by a peer without filters, takes someone else's addresses offline. Have the
  provider filter for your networks, and let a router of your own do so too.
- **FlowSpec also hits the innocent.** A rule against DNS amplification drops all UDP from port 53 to
  that network, including answers to its own resolvers there; list such servers in `never`.
- **DNS moves visitors, not attacks**, see [below](#moving-dns).
- **It was tested in a lab only**: BIRD and GoBGP in virtual machines, with addresses and AS numbers
  reserved for documentation ([what the lab covers](load-tests.md#attack-response-in-a-bgp-lab)). No real
  provider, router hardware or Cloudflare account was involved. Try yours at a quiet hour, with one test
  address and **Ask the provider** on the panel, and check from outside that the address goes away and comes
  back.

If something went wrong, **Withdraw** on the panel ends one request, `"mode": "off"` with
`sudo ditchddos reload` all of them, and stopping DitchDDoS withdraws BGP routes at once. Requests sent
over HTTP can also be undone in the provider's own panel; keep that login at hand.

## The link

```json
"defense": { "link": { "capacity_mbps": 1000, "alarm_percent": 70 } }
```

| Key | Default | Meaning |
|---|---|---|
| `enabled` | `true` | |
| `interfaces` | `[]` | Which to watch; empty takes every physical one |
| `capacity_mbps` | from the network card | Set what you pay for, if that is less. Virtual cards often report nothing or something made up |
| `capacity_pps` | none | Packets per second the server or provider can take |
| `alarm_percent`, `saturated_percent` | `70`, `95` | Shares of the capacity |
| `alarm_after_secs`, `clear_after_secs` | `5`, `60` | How long the load has to stay over or under |

The counters come from `/sys/class/net` and, where XDP counts destinations and one interface is
watched, from XDP: some drivers leave out what XDP dropped. 24 bytes per packet are added for the
preamble, checksum and gap on the wire, since a flood of small packets fills a link that its bytes
alone show half empty. Without a known capacity there is no alarm.

## Carpet bombing

`defense.carpet.enabled` has XDP count what arrives for each destination address, before any filter,
by kind of traffic. An attack is reported for a network (`v4_prefix` 24, `v6_prefix` 48) that gets at
least `min_mbps` or `min_pps`, `baseline_multiplier` times its usual traffic, on at least
`min_addresses` addresses, with no address taking more than `max_address_percent`. The delays are
those of `notifications.attack_detection`. It opens an L3 attack that names the networks, which
alerts and reports as any other.

This needs `ditchddos-l3` of the same release, tracks up to 8192 addresses (a flood over more, such
as one IPv6 network, is counted from a sample), and costs every packet one more map lookup: with
64-byte packets to one address, about 3 % fewer packets passed and 6 % fewer dropped a second
([how it was measured](load-tests.md#destination-counting)). With `defense.upstream.own_networks`
set, only those are looked at, which a router should do: it also sees what its own network sends out.

## Escalation

| Step | On a domain | On the node |
|---|---|---|
| `limit` | rate limits × `under_attack.rate_limit_factor` | the XDP limits of `xdp.under_attack` |
| `challenge` | Under Attack mode, where `under_attack.auto` is on | SYN proxy for every new connection, where it is configured |
| `ban` | the banning limit lowered once more, half as many unsolved challenges allowed | XDP bans floods four times sooner |
| `upstream` | – | the provider is asked, as `defense.upstream` allows |

An attack starts at `limit`. The next step comes after `step_up_after_secs` (30) in which the attack
kept getting through: on a domain, unblocked requests over the detection threshold or a backend that
is overloaded; on the node, passed packets over the threshold, an attack on a network, or a link at
its alarm. A step that works is kept. A full link goes straight to the last step, since nothing on
the server can help. After `step_down_after_secs` (300) of calm it goes back one step at a time.
`max_step` sets where it ends. The last 200 changes are kept with their reason, across restarts.

In `observe`, the default, the steps are only noted, and automatic Under Attack mode reacts to an
attack at once, as before. In `enforce` it waits for the `challenge` step. `under_attack.cluster_wide`
domains are switched by the panel as before, without waiting. Manual switches always work.

## Asking the provider

```json
"defense": {
  "upstream": {
    "mode": "suggest",
    "own_networks": ["203.0.113.0/24", "2001:db8:10::/48"],
    "never": ["203.0.113.1", "203.0.113.53"],
    "methods": ["flowspec", "http", "blackhole"],
    "bgp": {
      "local_as": 64512,
      "router_id": "203.0.113.2",
      "peers": [{ "address": "203.0.113.1", "remote_as": 64496, "password": "…" }]
    }
  }
}
```

- `mode`: `off`; `suggest` waits for you to approve each request on the panel; `enforce` sends them by
  itself. Start with `suggest`. `off` withdraws everything.
- It asks while the node is on the `upstream` step, or, with escalation `off`, while the link is full.
  Targets are the attacked networks and, while the link is at its alarm, single addresses that take a
  quarter of its traffic or more. If you withdraw a request, the node leaves that target alone for
  `ttl_secs`.
- Nothing outside `own_networks` is ever requested, nor anything for an address in `never`. A FlowSpec
  rule for a network around such an address comes with one that lets the address through, at most 32
  of them; other methods refuse that network. This holds for requests by hand too. A blackhole takes single addresses only and never one of the
  BGP session.
- `methods` is the order. The next one is tried when the link is still full after
  `next_method_after_secs` (60).
- Every request ends after `ttl_secs` (600), twice as long each time the same attack returns within a
  day, up to `max_ttl_secs`. If the attack goes on, it is asked for again. At most `max_active` (16)
  are there at once.
- Requests are saved in `state/defense.json` and sent again after a restart. A clean stop withdraws the
  routes, and when a node dies the BGP session goes down and takes them along. A request over HTTP has
  no such safety net: it is stopped once the node is back.

### BGP

The node speaks BGP itself and only ever announces; it takes no routes. The peer can be the provider's
router or a router of your own, such as BIRD, GoBGP, ExaBGP or FRR, which passes the routes on.

- **FlowSpec** (RFC 8955, 8956) drops or limits the attack's kind of traffic and leaves the rest.
  Reflected UDP and fragments are dropped; other UDP, SYN and ICMP are limited to
  `flowspec_rate_mbps` (10). Reflected UDP gets one rule per source port, at most four for one
  target: with a fifth port, one rule limits all UDP to the target instead. Plain TCP gets no rule,
  as that would cut every open connection. Few providers accept FlowSpec from customers: ask yours.
- **Blackhole** (RTBH, RFC 7999) drops everything to one address, so that address goes offline and the
  rest of the network stays up. It carries `blackhole_communities` (`65535:666`; providers often have
  their own, also as large communities `a:b:c`). `next_hop_v4` and `next_hop_v6` override the next hop.

Each peer takes `address`, `port` (179), `remote_as`, and optionally `password` (TCP MD5), `source` and
`ttl_security`. IPv6 routes and FlowSpec are used only when the peer offers them.
The session is marked CS6, which routers send ahead of a full queue. Ask whether your provider does: on a
link that drops BGP along with the rest, the session can fall just when it is needed. A second path, or
`http`, is safer.
A router of your own has to be told to pass the routes on. The node does not mark them `NO_EXPORT`, so
that it can; filter at your edge what must not leave.

BIRD 2 or 3 on your network:

```
flow4 table flow4tab;
protocol bgp ditchddos {
  local 203.0.113.1 as 64496;
  neighbor 203.0.113.2 as 64512;
  ipv4 { import where net ~ [ 203.0.113.0/24{32,32} ]; export none; };
  flow4 { table flow4tab; import all; export none; };
}
```

BIRD refuses a session for a while after an error (`error wait time`, a minute or more by default), so a
node that hung comes back only then. BIRD hands FlowSpec rules on to routers; it does not filter by them itself.

### HTTP

`http` lists requests to a provider's API, or to one that moves DNS to a standby node or a scrubbing
service:

```json
"http": [{
  "name": "provider",
  "start": { "method": "POST", "url": "https://api.example.com/blackhole",
             "headers": { "Authorization": "Bearer …" }, "body": "{\"ip\": \"{address}\"}" },
  "stop":  { "method": "DELETE", "url": "https://api.example.com/blackhole/{captured}",
             "headers": { "Authorization": "Bearer …" } },
  "capture": "result.id",
  "single_address": true
}]
```

`{address}`, `{network}`, `{prefix_len}`, `{id}`, `{node}`, `{ttl_secs}`, `{mbps}`, `{reason}` and
`{captured}` are filled in: encoded in a URL, escaped as a JSON string in a body. `capture` names a
field of the start request's reply that `stop` needs. Keep keys in `headers`; those are never shown
again and leave exports. A failed start is tried three times and then stopped, in case the provider
did act; a failed stop is repeated for a day and alerts you. 404 and 410 count as stopped.
Private addresses are refused unless `allow_private_outbound` is on.

### Moving DNS

You write each request once, from the provider's API documentation; the panel's form has examples to
start from. A request may also change a DNS record. This one turns on Cloudflare's proxy for a record
while the attack lasts, with a token that holds only `DNS: Edit` for that zone:

```json
"http": [{
  "name": "cloudflare-proxy",
  "start": { "method": "PATCH",
             "url": "https://api.cloudflare.com/client/v4/zones/ZONE_ID/dns_records/RECORD_ID",
             "headers": { "Authorization": "Bearer API_TOKEN", "Content-Type": "application/json" },
             "body": "{\"proxied\": true}" },
  "stop":  { "method": "PATCH",
             "url": "https://api.cloudflare.com/client/v4/zones/ZONE_ID/dns_records/RECORD_ID",
             "headers": { "Authorization": "Bearer API_TOKEN", "Content-Type": "application/json" },
             "body": "{\"proxied\": false}" },
  "single_address": true
}]
```

`{"content": "203.0.113.20"}` in the body points the record at another server instead. Before you rely on it:

- **It does not empty the link.** An attacker who knows the server's address goes on sending to it, and
  old addresses can be looked up in public DNS histories. DNS moves your visitors away from a full link.
  Only the provider, or a new address nobody knows, moves the attack.
- **It is slow.** Resolvers keep the old address until the record's TTL ends, some of them longer. Set a
  TTL of 60 to 300 seconds beforehand; lowering it during the attack is too late.
- **The other server has to be ready**: the same sites, certificates for the same names, enough
  capacity, and not on the same link.
- **Behind Cloudflare's proxy every connection comes from Cloudflare.** Add its networks to
  `listeners.trusted_proxies` beforehand, or its addresses are limited and banned as if they were
  clients. The proxy passes only HTTP and HTTPS on certain ports, ends TLS itself, and so sees your visitors' traffic.
  JA4 rules
  and client certificates then see Cloudflare instead of the visitor.
- **Mail and other records that name the same host change too.** Give mail a name of its own.
- **The API can refuse or be out of reach**, most likely during the attack: Cloudflare limits requests per
  user, and the call leaves over the link that is full. The node tries three times and alerts you. If the
  `stop` request keeps failing, the record stays changed until you change it back.
- **The record goes back** when the request ends after `ttl_secs`. With a short `ttl_secs` and a long attack it
  switches to and fro, so set it well over the TTL: 3600 or more.
- Put `RECORD_ID` of the A **and** the AAAA record in, as two requests; otherwise visitors with IPv6 stay.
- The token is stored in `config.json` on the node. Give it `DNS: Edit` for that one zone, nothing else.

## Bans shared in the cluster

With `shared_bans.mode` `enforce`, a client one node bans for an attack is banned on the others within
a few seconds, with the same end, the rule and the node it came from. `observe` counts what would have
been banned.

- Only bans the WAF decided on are shared: they follow a completed connection. XDP's own bans never
  are, since the source of a packet flood can be forged and would get someone else banned everywhere.
  `include_rate_limits` (`false`) adds those of rate limits, which hit people behind a shared address
  more often.
- A node takes at most `max_per_minute` (300), for at most `max_ban_secs` (a day), and never an
  address it protects: its own, its administrators', trusted proxies, backends, cluster nodes, resolvers.
- Each node that shared bans in the last ten minutes has an equal share of that number, and up to half
  of it stays free for nodes below their share, so one that went wrong does not shut the others out.
- An address you unban is not banned again by copies still on their way for ten minutes.
- One wrong ban now reaches every node. Run `observe` for some days first, and put your own offices and
  partners in the IP whitelist.
- The panel carries the bans, so they stop while it is down. Nodes before v0.0.6 are left out, and so
  are nodes that get only some of the settings, without the bans: they receive none and pass none on.

## Alerts and metrics

The events `link_saturated`, `upstream_mitigation` and `escalation` go to channels that list them.
`ditchddos_link_*`, `ditchddos_carpet_networks`, `ditchddos_escalation_step`,
`ditchddos_upstream_requests`, `ditchddos_bgp_session_up` and `ditchddos_shared_bans_total` are described
in [prometheus.md](prometheus.md); the API is in
[api/general/attack-response.md](api/general/attack-response.md).
