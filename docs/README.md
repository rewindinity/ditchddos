# DitchDDoS documentation

DitchDDoS has two layers with their own documentation, and this folder for the stack as a whole.

## The whole stack

| Document | For whom | Contents |
|---|---|---|
| [getting-started.md](getting-started.md) | Everyone | Requirements, install, first setup, first domain, the emergency switch |
| [homelab.md](homelab.md) | Beginners | One server and a few sites: setup, everyday tasks in the panel and on the command line |
| [architecture.md](architecture.md) | Operators, contributors | How L3 and L7 work together, request and packet paths, clusters, where state lives |
| [development.md](development.md) | Contributors | Repository layout, building, tests, code map, OpenAPI, CI and releases |

## L7: WAF, reverse proxy, panel ([`ditchddos-l7/docs/`](../ditchddos-l7/docs/))

| Topic | Document |
|---|---|
| Installing, updating, packages, releases | [installing.md](../ditchddos-l7/docs/installing.md), [upgrade-notes.md](../ditchddos-l7/docs/upgrade-notes.md) |
| First-run setup | [setup.md](../ditchddos-l7/docs/setup.md) |
| `config.json` reference | [configuration.md](../ditchddos-l7/docs/configuration.md) |
| WAF layers and rules, GraphQL, gRPC, rule tests | [waf.md](../ditchddos-l7/docs/waf.md) |
| Under Attack mode | [under-attack.md](../ditchddos-l7/docs/under-attack.md) |
| Link, provider mitigation (BGP, API, DNS), escalation, shared bans | [attack-response.md](../ditchddos-l7/docs/attack-response.md) |
| High availability: shared address, anycast | [high-availability.md](../ditchddos-l7/docs/high-availability.md) |
| Cache and compression | [cache.md](../ditchddos-l7/docs/cache.md) |
| Feeds, country and ASN sets | [feeds.md](../ditchddos-l7/docs/feeds.md) |
| Controlling XDP from L7 | [xdp.md](../ditchddos-l7/docs/xdp.md) |
| Clusters: panel and workers | [cluster.md](../ditchddos-l7/docs/cluster.md) |
| Monitoring, Prometheus, Grafana | [monitoring.md](../ditchddos-l7/docs/monitoring.md), [prometheus.md](../ditchddos-l7/docs/prometheus.md), [grafana/](../ditchddos-l7/docs/grafana/) |
| Building from source | [building.md](../ditchddos-l7/docs/building.md) |
| Load tests and results | [load-tests.md](../ditchddos-l7/docs/load-tests.md) |

### Panel API

[`ditchddos-l7/docs/api/README.md`](../ditchddos-l7/docs/api/README.md) explains the conventions and
lists every category (statistics, domains, WAF, bans, XDP, backups, ...); tokens and permissions
are in [authentication.md](../ditchddos-l7/docs/api/authentication.md) and
[permissions.md](../ditchddos-l7/docs/api/permissions.md). The complete machine-readable
description of all 217 routes (panel, cluster workers, setup) is
[`openapi.yaml`](../ditchddos-l7/docs/api/openapi.yaml), generated from the code and those pages.

## L3: XDP filter ([`ditchddos-l3/docs/`](../ditchddos-l3/docs/))

| Topic | Document |
|---|---|
| The `ditchddos-xdp` command | [cli.md](../ditchddos-l3/docs/cli.md) |
| What is filtered, presets, limits | [filters.md](../ditchddos-l3/docs/filters.md) |
| Host firewall and protocol filters | [firewall.md](../ditchddos-l3/docs/firewall.md) |
| Servers behind the host, game and voice filters, TCP state, signatures | [services.md](../ditchddos-l3/docs/services.md), [sources of the presets](../ditchddos-l3/docs/services.md#sources-of-the-presets) |
| SYN proxy and QUIC checks | [synproxy-quic.md](../ditchddos-l3/docs/synproxy-quic.md) |
| BPF maps (the ABI L7 uses) | [maps.md](../ditchddos-l3/docs/maps.md) |
| Building, testing on real kernels | [building.md](../ditchddos-l3/docs/building.md), [testing.md](../ditchddos-l3/docs/testing.md) |
