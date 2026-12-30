# AGENTS.md: ditchddos-l7

The L7 layer of DitchDDoS, a Rust 2024 crate: WAF, reverse proxy (HTTP/1.1, 2, 3), challenges,
cache, ACME, the management panel with its API, the cluster API, and control of the XDP layer.
**Read the repository's [AGENTS.md](../AGENTS.md) first**: the code map rules (run `make map` at the
repo root before and after a task), the commands table (run from this directory), the domain
routing and golden-path tables, the conventions and the upgrade rules are all there. This file
only adds what is specific to L7.

## Before you finish

1. `cargo clippy --all-targets` and `cargo test` pass; `rustfmt --edition 2024` on the files you
   touched (never crate-wide `cargo fmt`).
2. New UI strings exist in every `locales/*.json` (`cargo test i18n`).
3. New or changed routes: document them in `docs/api/` (a `METHOD /path` heading or table row, and
   the permission in `docs/api/permissions.md`), then `make openapi` at the repo root: it refreshes
   `.agent/schema_summary.md` (the route tests read it) and regenerates `docs/api/openapi.yaml`
   (never edit it by hand; CI checks it is current).
4. New config keys: `docs/configuration.md`, and a `To vX.Y.Z:` entry in `docs/upgrade-notes.md`
   if operators must act.
5. `make map` was run last at the repo root and `.codemap/` is part of the change.

## Documentation map

| Topic | File |
|---|---|
| Installing, upgrading, release builds | `docs/installing.md`, `docs/upgrade-notes.md` |
| First-run setup | `docs/setup.md` |
| `config.json` reference | `docs/configuration.md` |
| WAF, Under Attack mode, cache, feeds, XDP control | `docs/waf.md`, `docs/under-attack.md`, `docs/attack-response.md`, `docs/high-availability.md`, `docs/cache.md`, `docs/feeds.md`, `docs/xdp.md` |
| Cluster (panel and workers) | `docs/cluster.md` |
| Monitoring, Prometheus, Grafana | `docs/monitoring.md`, `docs/prometheus.md`, `docs/grafana/` |
| Panel and cluster HTTP API | `docs/api/README.md` (by category), `docs/api/openapi.yaml` (full spec) |
| Load tests, building | `docs/load-tests.md`, `docs/building.md` |
