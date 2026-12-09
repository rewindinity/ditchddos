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

**Administration → Clusters** on the main node lists the nodes it sends to. **Add a node** asks for
the address this node reaches it at (an IP address or a host name, port `9443` unless changed) and
issues one command:

```sh
echo 'ddjoin1.…' | sudo ditchddos cluster join
sudo systemctl restart ditchddos
```

Run both on the other node, which must be installed and set up already, and let the main node
through to the port there. The token holds the cluster key, the cluster CA and a server certificate
for that address with its private key, so it works for 24 hours and should not be shared; **New join
command** issues another at any time. The panel keeps the CA in `certs/cluster/` (`ca.pem`, `ca.key`,
`panel-client.pem`, `panel-client.key`, the same files the setup's "generate the cluster CA" writes);
the joined node writes `certs/cluster/join-ca.pem`, `join-node.pem` and `join-node.key`, and sets
`cluster.api_key`, `api_bind`, `tls` and, when it had none, `accept` with every scope. Nothing else
of its configuration changes. A main node with cluster certificates of its own is asked before the
panel replaces them with ones it manages; nodes that trust only the old CA then join again.

Each node card shows its state (`In sync`, `Out of sync`, `Partly synced` when the node took the
configuration but refused some item, such as a file, which is listed, and `Unreachable`), its release
and what it gets. **Choose what it gets** sets, per node:

- the kinds of settings (scopes, below), or the whole configuration as for a worker from before
  scopes, which then keeps no domains of its own;
- every domain, or only chosen ones. A domain the node took from here and no longer gets is removed
  there; its own domains stay;
- under **Settings of single domains**, domains that get other domain scopes than the node's, such as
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

## Domains of the node's own

A node that takes pushes may host other domains as well: add them in its own panel. Only the domains
the source sent are the source's to manage; the receiver's panel refuses edits to those (in the
scopes it takes), and accepts any change to its own domains, which the source never changes or
removes. The Clusters page of the receiver lists them.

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

The node's own settings (`node_id`, listeners, panel, cluster, metrics) are never synced. Domains are
merged by name: one that exists only on the receiver stays, and one the source deletes, or stops
sending, is deleted on the receiver only if it came from that source (`state/cluster-sync.json`
records the origin). A scope edited on the receiver since its last push is held, not overwritten;
its Clusters page shows the held push with a diff per scope to take or discard. When the source is
gone, promote the receiver in the panel or with `ditchddos cluster promote`: everything becomes
editable, ACME runs there again, and pushes from the old source wait for review when it comes back.
A worker that predates scopes still receives the whole configuration, as before. With `cluster.tls`
used both ways, the certificate needs both the server and the client usage.

Feed files the main node fetches, such as bitwire's lists of several million networks, are pushed as
they are: a node takes up to 6 million networks per file, as many as a feed may hold.
