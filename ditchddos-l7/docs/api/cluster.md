# Cluster worker API

The API a panel uses to drive its worker nodes, under `/cluster/v1/` on the worker's
`cluster.api_bind`. You do not normally call it yourself: the panel API's cluster routes
([general/system.md](general/system.md)) and its per-node answers go through it. It is documented
so that the traffic between panel and workers can be audited. Setting up a cluster:
[../cluster.md](../cluster.md).

## Authentication

- **Mutual TLS** with the cluster CA (`cluster.tls`): both ends check each other's certificate.
- **The node's key**: `Authorization: Bearer <key>`, compared with the worker's `cluster.api_key`
  in constant time. A worker without a key refuses everything. A wrong key: `401 invalid API key`,
  checked before the body is read.
- **What the node takes** (`cluster.accept`): files, feed updates and certificate renewals of a scope
  it does not take answer `403`, and a promoted node answers `409` to every file. A protection check
  against the node itself, or against a machine a limited source may not name, answers `422`.

Bodies and answers are JSON, with the same error shape as the panel API (`{"error": "…"}`). Types
are in `src/cluster/wire.rs`. A panel and its workers may run different releases during a rollout,
so fields are added, never removed, and new behaviour is negotiated.

## Routes

| What it does | Route |
|---|---|
| Node state: version, revision of the applied configuration and the stored files, sync health | `GET /cluster/v1/state` |
| Replace the node's configuration (pushed by the panel's sync) | `PUT /cluster/v1/config` |
| Reload the configuration from disk | `POST /cluster/v1/reload` |
| Store a file the configuration refers to (certificates, sets, templates) | `PUT /cluster/v1/files/{kind}/{name}` |
| Delete such a file | `DELETE /cluster/v1/files/{kind}/{name}` |
| Change the node's own API key (key rotation) | `PUT /cluster/v1/api-key` |
| Replace the node's cluster TLS certificate (CA rotation) | `PUT /cluster/v1/tls` |
| Leave the cluster | `POST /cluster/v1/leave` |
| XDP bans on the node | `GET /cluster/v1/xdp/bans` |
| XDP status of the node | `GET /cluster/v1/xdp/status` |
| XDP drop counters | `GET /cluster/v1/xdp/drops` |
| Lift one XDP ban | `DELETE /cluster/v1/xdp/bans/{ip}` |
| Empty one ban preset | `DELETE /cluster/v1/xdp/presets/{preset}` |
| Set the node's own XDP limits | `PUT /cluster/v1/xdp/limits` |
| Upstream health as the node sees it | `GET /cluster/v1/upstreams` |
| Cache entries of one domain (`?search=`) | `GET /cluster/v1/cache/{domain}` |
| Purge the cache of one domain | `DELETE /cluster/v1/cache/{domain}` |
| Purge the cache of one domain (same as DELETE) | `POST /cluster/v1/cache/{domain}` |
| Open client connections of one domain (`?filter=`) | `GET /cluster/v1/connections/{domain}` |
| Certificates on the node | `GET /cluster/v1/certificates` |
| Renew one domain's certificate | `POST /cluster/v1/certificates/{domain}/renew` |
| Statistics report for the panel | `GET /cluster/v1/report` |
| Feed state | `GET /cluster/v1/feeds` |
| Who updates feeds: the node itself or the panel | `PUT /cluster/v1/feeds/mode` |
| Update one feed now | `POST /cluster/v1/feeds/{name}/update` |
| Apply a held (suspicious) feed update | `POST /cluster/v1/feeds/{name}/apply-held` |
| Update history of one feed | `GET /cluster/v1/feeds/{name}/history` |
| Country sets | `GET /cluster/v1/countries` |
| Update country sets | `POST /cluster/v1/countries/update` |
| Apply a held country set update | `POST /cluster/v1/countries/{iso}/apply-held` |
| ASN sets | `GET /cluster/v1/asns` |
| Update ASN sets | `POST /cluster/v1/asns/update` |
| Apply a held ASN set update | `POST /cluster/v1/asns/{name}/apply-held` |
| Ask the provider, approve or withdraw (`action` as in the panel API, and `by`) | `POST /cluster/v1/defense` |
| Bans this node offers, after `?epoch=` and `&after=` | `GET /cluster/v1/shared-bans` |
| Bans from other nodes | `POST /cluster/v1/shared-bans` |
| The node's traffic sample run through two versions of a domain (`current`, `proposed`) | `POST /cluster/v1/replay` |
