# Operating modes and clusters

The three roles a node can run, its ports, and how edges sync configuration with each other.

Back to the [ditchddos-l7 README](../README.md).

| Mode           | Runs                                                  | Typical host                |
| -------------- | ----------------------------------------------------- | --------------------------- |
| `--all`        | WAF and proxy, XDP integration, panel                 | a single node               |
| `--waf-only`   | WAF and proxy, XDP integration, cluster API on `9443` | a worker managed by a panel |
| `--panel-only` | panel, cluster manager pushing to workers; never XDP  | a control node              |

`--no-xdp` runs the WAF without the pinned maps, for a host without the L3 filter or one behind a load
balancer, where XDP would only see the balancer. Bans are then enforced by L7 itself. A flag on the
command line wins; otherwise `role` in `config.json` decides (`{ "mode": "waf-only", "xdp": true }`),
and without either the node runs `--all` with XDP.

| Port | Protocol | What                                                         |
| ---- | -------- | ------------------------------------------------------------ |
| 80   | TCP      | HTTP, ACME HTTP-01                                           |
| 443  | TCP, UDP | HTTPS, HTTP/3                                                |
| 8998 | TCP      | panel (and the setup until it has finished)                  |
| 9443 | TCP      | cluster API on workers; loopback unless `cluster.tls` is set |
| 9100 | TCP      | Prometheus metrics; loopback unless `metrics.tls` is set     |

## Joining a node from the panel

**System → Clusters** on the main node lists the nodes it sends to. **Add a node** asks for
the address this node reaches it at (an IP address or a host name, port `9443` unless changed) and
issues one command:

```sh
echo 'ddjoin1.…' | sudo ditchddos cluster join
sudo systemctl restart ditchddos
```

Run both on the other node, which must be installed and set up already, and let the main node
through to the port there. The token holds the node's own API key, the cluster CA and a server
certificate for that address with its private key, so it works for 24 hours and should not be
shared. Once the node has joined, the first sync round gives it a new key, and the one in the
command opens nothing any more; the round after the 24 hours does the same for a command that was
never run. **New join command** issues another at any time: with a new key for a node that never
joined, and with the current one for a node already here, which keeps syncing until it joins again.
The certificate in a command stays valid for its year, but without a key it opens nothing. A node
that cannot be given a new key shows a warning; use **New key for this node** then, and also after
an upgrade from v0.0.5 or older for nodes that joined before it. The panel keeps the CA in `certs/cluster/` (`ca.pem`, `ca.key`,
`panel-client.pem`, `panel-client.key`, the same files the setup's "generate the cluster CA" writes);
the joined node writes `certs/cluster/join-ca.pem`, `join-node.pem` and `join-node.key`, and sets
`cluster.api_key`, `api_bind`, `tls` and, when it had none, `accept` with every scope. Nothing else
of its configuration changes. A main node with cluster certificates of its own is asked before the
panel replaces them with ones it manages; nodes that trust only the old CA then join again.

Every node has a key of its own (`cluster.peers.<url>.api_key`; a node without one still gets
`cluster.api_key`), so one node's key opens no other: removing a node cuts it off, and **New key for
this node** changes one key without touching the rest. **New keys for every node** gives each node a
new key, and this node a new `cluster.api_key` unless it takes pushes itself (its source owns that
key). If any node refuses, the others get their old keys back.

Certificates the panel issues are valid for a year. From 60 days before the end, each sync round
gives a node a new certificate, which it serves from the next connection on without a restart, and
renews the panel's own client certificate. A node with a certificate of its own, or one before
v0.0.5, is reported from 30 days before the end: issue a new join command for it.

**Check connection** goes through reaching the node step by step (address, port, certificates, key,
release) and stops at the first that fails, with what to do about it, such as a certificate made for
another address or a firewall that drops the port.

Each node card shows its state (`In sync`, `Out of sync`, `Partly synced` when the node took the
configuration but refused some item, such as a file, which is listed, and `Unreachable`), its release
and what it gets. The **Synchronization** tab of the Clusters page (`#/clusters/sync`, also opened by
**Choose what it gets** on a card) holds all of it. **Domains on each node** is a table of every domain
against every node: tick which node gets which domain, turn on **This node only** for a domain no
node may get, and choose per node whether domains added later are sent too. The first row and the
**Every node** column tick a whole column or row at once, and a filter above the table narrows long
lists. The ticks of all nodes are saved together after one confirmation; leaving the page with unsaved
ones asks first. A cell marked **Not there yet** is saved but the node has not taken it, as when it is
down; **Still there** is a domain it removes at its next round. **Sync now** on a card, or next to the
chosen node, shows what the next round changes there and runs it for that node alone. The dialog
that adds a domain asks which nodes get it, and the domain's own settings page lists them.
**What a node gets** sets, for the node chosen there:

- the kinds of settings (scopes, below). A node that still gets the whole configuration, as a worker
  from before scopes, is marked outdated and can be switched; new nodes always get scopes;
- every domain, or only chosen ones. A domain the node took from here and no longer gets is removed
  there; its own domains stay;
- in the domain table under **What of it**, domains that get other domain scopes than the node's, such as
  only `waf` and `certificates` for `panel.example.com`. A domain the node does not have yet arrives
  whole once; after that only its chosen parts follow. This needs the node on v0.0.5 or later; an older
  one is shown as refusing the configuration until it is updated.

These choices live in `cluster.peer_scopes` (the scopes, by node URL) and `cluster.peers`:

```json
"cluster": {
  "worker_nodes": ["https://10.0.0.2:9443"],
  "peer_scopes": { "https://10.0.0.2:9443": ["domains", "domain_backends", "waf", "certificates"] },
  "peers": { "https://10.0.0.2:9443": {
    "name": "backup-de",
    "domains": ["shop.example", "panel.example.com"],
    "domain_scopes": { "panel.example.com": ["waf", "certificates"] } } }
}
```

A domain's **Settings** page has the same choices for that one domain: which nodes get it and
whether a node gets only some of its settings. On a receiving node it says what the source manages
of that domain, and the domain list marks each domain as synced or the node's own.

## Nodes that fetch instead of being reached

**Add a node** offers two ways to connect:

- **This node sends to it** (the default): this node dials the node's cluster API, as above. The
  node needs a port this node can reach.
- **It fetches from this node**: the node dials this one and keeps a few TLS connections open; this
  node sends its usual requests over them. The node opens no port of its own, so it may sit behind
  NAT, a home router or a firewall that takes no incoming connections. It needs a name, which it goes
  by here (`pull://backup-de` in `cluster.worker_nodes`), and the address and port it reaches this
  node at.

Both ways carry the same requests, so everything works alike for either: the choices of what a node
gets, statistics, connections, bans, feeds, **Check connection**, certificate renewal, CA rotation
and **Remove**. A node that fetches shows "Fetches from this node" and the address it connected from.

With the first node that fetches, this node listens for them on `cluster.pull_listener`, port `9443`
unless its own cluster API uses that one, and keeps that port open in its XDP firewall. Every node
that fetches uses the same address and port; the panel refuses another while one is joined. The
listener's certificate, `certs/cluster/source-<address>.pem`, comes from the cluster CA and is
renewed and moved to a new CA by itself. Removing the last node that fetches closes the port.
`cluster.allowed_networks`, when set, holds for this port too: a node that fetches from elsewhere
is dropped before the TLS handshake.

```json
"cluster": {
  "worker_nodes": ["pull://backup-de"],
  "pull_listener": { "bind": "0.0.0.0:9443", "address": "203.0.113.5" }
}
```

On the node, the join command sets `cluster.source` and leaves `cluster.api_bind` empty:

```json
"cluster": { "api_bind": "", "source": { "url": "https://203.0.113.5:9443", "name": "backup-de" },
             "tls": { "…": "…" }, "accept": ["…"] }
```

Its log says why it cannot connect, once per change: a wrong address, a closed port, a certificate
for another address, or a key the source no longer knows. Both ends check each other's certificate
against the cluster CA, and the node also sends its key; a connection waits at most 90 seconds before
the source closes it and the node opens a fresh one, so NAT tables never forget it. A node that first
connects after its join command ended is refused and needs a new command. Release 0.0.4 and
older cannot join this way.

## Domains kept on this node

A domain's **Settings** page has **Keep on this node only** on a node that sends to others, and the
**Add domain** form offers it too. No node gets such a domain, whatever it is set to get, and nodes
that took it before remove it (their own domains of the same name stay). The domain list marks it
"this node only". The list lives in `cluster.local_domains`.

Together with the choices above, a source can send every domain but a few, or only chosen ones, and
each receiving node keeps the domains added there next to those it gets.

## Leaving a cluster

```sh
sudo ditchddos cluster leave            # the domains the source sent become this node's own
sudo ditchddos cluster leave --remove-domains
sudo systemctl restart ditchddos
```

The node stops taking pushes: its cluster API settings, the key its source had and the join
certificate go, ACME runs for every domain again, and nothing else changes. A node that sends to
nodes of its own keeps the certificate for them, and each gets the old key as its own in
`cluster.peers`; if those nodes shared that key with the source, use **New keys for every node**. Remove it in the source's panel as well.

**Remove** on the node's card does both at once when the node runs v0.0.5 or later: it asks the node
to leave (keeping the domains it got, or removing them) and then forgets it here. When the node
cannot be reached, the panel says so and offers to remove it here only; run `cluster leave` on the
node then. `--remove-domains` removes only the domains that arrived from the source: a domain the
node already had before it joined stays.

## Profiles and what a change does

The node editor offers three profiles: **Full standby** (everything), **Sites without backends**
(domains, WAF, certificates, lists and bans; each node keeps its own backend addresses) and
**Protection only** (rules, lists and bans for the domains both nodes have). **Chosen by hand** shows
every kind with a line on what it covers. **Save** first lists what changes for the node: domains it
starts getting or loses, kinds it gains or no longer gets, and domains with settings of their own.

## How domains merge on a node that already has some

When a node that already serves domains joins, or gets a new profile:

- a domain the source has and the node lacks is added;
- a domain both have takes the source's settings, for the kinds the node gets; paths in
  `cluster.local_paths` and the Under Attack switch stay the node's;
- a domain only the node has stays as it is.

## Domain pages on a receiver

On the node that receives, the domain pages whose kinds the source manages show "Managed by …" and
are read-only; pages that mix kinds name those the source manages, and saving a change to them is
refused. Promoting the node (**Edit here**) makes every page editable again.

## Moving to a new cluster CA

**System → Clusters → Advanced → Move to a new CA** replaces the CA the panel keeps in
`certs/cluster/`. Every node first trusts both CAs and gets a certificate from the new one; then the
panel switches its client certificate, and the nodes drop the old CA. No restart is needed. If a node
refuses the first step, every node goes back to the old CA. Nodes that cannot take part (unreachable,
older than v0.0.5, or with certificates of their own) stop the move unless you continue without them;
they then need a new join command.

## Feeds on each node

A node on v0.0.5 or later fetches the feeds of its configuration itself (IP lists, countries, ASNs),
on the schedule the source sets, instead of getting the files: the first sync round switches it over,
and from then on the source sends no feed files to it and removes none there. A feed the source adds
is fetched there as soon as the configuration arrives. The node card shows "Fetches its feeds itself",
and the Feeds pages of the source list each node's runs. Older nodes keep getting the files.

## Domains of the node's own

A node that takes pushes may host other domains as well: add them in its own panel. Only the domains
the source sent are the source's to manage; the receiver's panel refuses edits to those (in the
scopes it takes), and accepts any change to its own domains, which the source never changes or
removes. The Clusters page of the receiver lists them.

`cluster.accept` holds for files as well: the source neither writes nor deletes certificates, sets or
templates of a scope the receiver does not take. It also cannot run or approve feed updates without
`sets_feeds`, country and ASN updates without `sets_geo_asn`, or certificate renewals without
`certificates`. Whatever a node accepts, the source's key still lets it read the node's state, purge
its cache, lift bans, set its XDP limits, replace the cluster key and the certificate of a join
command, and make it leave the cluster.

A source may have a node run a protection check against another machine, but never against the node
itself, over loopback or on a link-local address. With an `accept` list short of every scope the only
targets are the source's own address and the nodes this one names by IP address in `cluster`.

## Edges that sync each other

Two `--all` edges, such as a primary and a standby that both send clean traffic to the same homelab
over WireGuard, can share domains, WAF settings and certificates while each keeps its own backend
addresses. The join command above sets this up. By hand, the pushing edge lists the other in
`cluster.worker_nodes` and names what it sends in `cluster.peer_scopes`; the receiving edge sets
`cluster.accept` (which starts its cluster API, with the same mutual TLS a worker uses) and may keep
any path with `cluster.local_paths`:

```json
"cluster": { "api_bind": "0.0.0.0:9443", "tls": { "…": "…" },
             "accept": ["domains", "waf", "under_attack", "certificates", "sets_custom", "alerts"],
             "local_paths": ["domains.*.mode.backends", "domains[\"homelab.example\"].limits"] }
```

| Scope | What it carries |
| --- | --- |
| `domains` | the domain list and everything about each domain no other scope claims, error page templates, the cookie secret |
| `domain_backends` | backends, their TLS and health settings, static roots, uptime monitors |
| `waf` | each domain's `waf` block, scan protection, User-Agent sets, the JA4 tool list, `ipv6` |
| `under_attack` | Under Attack settings, never the current switches |
| `certificates` | the custom (uploaded) and ACME certificates and keys of the domains that get it (over TLS only), `acme`; the receiver runs no ACME for those domains |
| `sets_custom`, `sets_feeds`, `sets_geo_asn` | own lists, feed definitions, country and ASN selections and files |
| `bans`, `alerts`, `xdp`, `telemetry` | manual bans and threat reporting; notification channels and reports; XDP settings; the statistics database |

A push to a node with scopes holds only what that node takes; the rest, such as the cookie secret, the
database URL or notification channels, does not leave the source. Two things go further than the
scope names: with `domains` each domain is sent whole, since one the node lacks arrives whole, and
`waf` brings the domain's Under Attack settings, which only a node on v0.0.5 or older applies.

The node's own settings (`node_id`, listeners, panel, cluster, metrics) are never synced. Domains are
merged by name: one that exists only on the receiver stays, and one the source deletes, or stops
sending, is deleted on the receiver only if it came from that source (`state/cluster-sync.json`
records the origin). A scope edited on the receiver since its last push is held, not overwritten;
its Clusters page shows the held push with a diff per scope to take or discard. When the source is
gone, promote the receiver in the panel or with `ditchddos cluster promote`: everything becomes
editable, ACME runs there again, and pushes from the old source wait for review when it comes back.
Its files (lists, bans, templates, certificates) are refused meanwhile, not held: they arrive once the
node is given back to the source. A scope that only single domains take is held like any other, and
taking one held scope leaves the others as they are, also for those domains.
A worker that predates scopes still receives the whole configuration, as before. With `cluster.tls`
used both ways, the certificate needs both the server and the client usage.

An older node that still gets feed files takes up to 6 million networks per file, as many as a feed
may hold, so large lists such as bitwire's arrive whole.

## Shared bans

`defense.shared_bans` bans a client on every node once one node caught it attacking: see
[attack response](attack-response.md#bans-shared-in-the-cluster).

## When a node fails

Nodes of a cluster share settings, not traffic. To have one take over the address of another, or to
announce a network from several, see [high availability](high-availability.md).

## Alerts

Besides `node_down` (a node unreachable or out of sync), the `cluster_sync` event reports a push that
waits for review on a node, a node that runs another release, and a node's cluster certificate that
ends within 30 days and cannot be renewed. Each is sent once, and again once resolved.
