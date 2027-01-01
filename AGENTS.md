# AGENTS.md: DitchDDoS

Instructions for code agents (Claude Code, Codex, Cursor and others) working in this repository.
People are welcome to read it too; the user documentation starts at [README.md](README.md).

Anti-DDoS stack: `ditchddos-l3` (C, XDP/eBPF filter + libbpf loader) and `ditchddos-l7` (Rust 2024
crate: WAF, reverse proxy HTTP/1.1/2/3, challenges, cache, ACME, management panel, cluster API).
L7 opens L3's pinned maps under `/sys/fs/bpf/ditchddos` and writes bans/presets there.

## Code map: refresh it before and after every task (mandatory)

1. **Before you start:** run `make map` (repo root), then read `.codemap/CODEMAP.md` (every
   directory with its purpose and main symbols). Do not explore with broad `find`, `ls -R`, `tree`
   or unscoped `grep -r`: route with the table below and the map.
2. **Find code with the map:** `grep ' Name' .codemap/symbols.txt` (every definition with
   `file:line`), or `tools/codemap/codemap.sh def|outline|callers|callees|refs|tests NAME`
   (`ConfigEngine.load`, `WafEngine.evaluate`). `.agent/schema_summary.md` has what the code map does
   not: SQL tables, all HTTP routes with handler names, the config.json serde tree, the disk layout,
   BPF maps/structs/presets. Then read only the line range you need. Never read a whole 1000+ line
   file (api.rs, notifier.rs, cache.rs, panel_api.rs, the BPF .c files). Results are matched by
   name, not type: confirm in the source before editing.
3. **Golden path cloning.** Before adding a feature, read only the golden-path file for that layer.
4. **When you finish** any task that changed code: run `make map` and include `.codemap/` and
   `.agent/schema_summary.md` in the change. CI fails when `.codemap/` is stale, and the panel route
   tests (`every_api_route_needs_a_session`, `every_route_of_the_router_has_a_requirement`) take
   their route list from `.agent/schema_summary.md`, so a new route is tested only after `make map`.

If `make map` fails because Go or a C compiler is missing, try `make map-tool-download` (prebuilt
binary of the pinned version, Linux and Windows); if that fails too, say so in your report; never skip it
silently.

Layer-specific notes: [ditchddos-l3/AGENTS.md](ditchddos-l3/AGENTS.md),
[ditchddos-l7/AGENTS.md](ditchddos-l7/AGENTS.md). Documentation index: [docs/README.md](docs/README.md).

## Commands (run from `ditchddos-l7/` unless noted)

| Task | Command |
|---|---|
| All targets / pull request checks | `make help` / `make validate` (repo root; no root or PostgreSQL needed) |
| Type-check | `cargo check --all-targets` |
| Lint | `cargo clippy --all-targets` |
| Format | `rustfmt --edition 2024 <touched files>` (never crate-wide `cargo fmt`: unrelated files aren't fmt-clean) |
| All tests | `cargo test` (PostgreSQL and pinned-XDP tests are `#[ignore]`d) |
| One test file | `cargo test --test waf_layers` ; one test: `cargo test --test waf_layers <name>` |
| Unit tests of a module | `cargo test --lib waf::rate_limit` |
| PostgreSQL tests | `DITCHDDOS_TEST_POSTGRES_URL=postgres://ditch:ditch@127.0.0.1/ditch cargo test --test telemetry_postgres --test panel_postgres --test config_database -- --ignored` (`docker compose up -d --wait` for the DB) |
| i18n catalog | `cargo test i18n` (fails on a UI string missing from any `locales/*.json`) |
| Bench | `cargo bench --bench ipset_lookup` |
| Run locally | `cargo run -- --all --no-xdp --base-dir ./dev-base` (modes: `--all`/`--waf-only`/`--panel-only`) |
| Validate config | `cargo run -- --base-dir ./dev-base check-config` |
| Fuzzing | `fuzz/run.sh [TARGET…]` (libFuzzer on stable, `SECS`, `JOBS`); `cargo test --test http_fuzz` |
| BGP lab | `tests/deploy/bgp-lab.sh` (KVM, needs `BIRD_DIR`; `ONLY=flowspec,…`, ~6 min) |
| Release / audit | `make` ; `make audit` (cargo-audit + cargo-deny) |
| L3 build | `make -C ditchddos-l3` (repo root) |
| L3 real kernel | `ditchddos-l3/tests/vm-test.sh` (KVM, no sudo, ~3 min; datapath, CLI, `tests/xdp_pinned.rs`, L7, emergency switch, virtio_net) |
| Installer test | `ditchddos-l7/tests/deploy/install-test.sh` (no root: `unshare -rm` + overlays + systemd stubs, ~1 min) |
| Real distros | `ditchddos-l7/tests/deploy/cloud/run.sh all` (cloud images of Debian 12/13, Ubuntu 22.04/24.04 in KVM, browser, VPS NIC in docker; ~30 min) |
| BPF object on distro kernels | `ditchddos-l3/tests/fetch-kernels.sh DIR`, then `OBJECT=… KERNEL=… MODULES=… ditchddos-l3/tests/vm-test.sh` |
| Refresh the code map | `make map` (repo root; codemap + `.agent/schema_summary.md`), check: `make map-check` |
| Regenerate the OpenAPI spec | `make openapi` (repo root), check: `make openapi-check` |
| Release package | `make package VERSION=vX.Y.Z TAG=linux` (repo root); CI does it on a pushed tag |
| Install / update a server | `sudo bash install.sh` (menu; `install`/`update`/`repair`/`uninstall`/`status`, `--yes`, `--package FILE`) |
| Emergency off/on (server) | `sudo ditchddos-off` / `sudo ditchddos-on` (`scripts/ditchddos-emergency`) |

## Domain routing (paths under `ditchddos-l7/src/` unless noted)

| Domain | Entry | Notes |
|---|---|---|
| Startup, runtime wiring | `main.rs`, `lib.rs` (`RuntimeContext::bootstrap`) | lib.rs re-exports the public API |
| CLI flags, subcommands | `cli.rs` | `Command`, `OperatingMode` |
| Everyday commands (`status`, `doctor`, `menu`, `domain`, `ban`, `panel`, `reload`) | `operate.rs` | bans and reload go through `control.rs`; `domain add` shares `setup/answers.rs` `apply_domain` |
| Config model / engine | `config/model/mod.rs` (`DitchConfig`; sections in `model/{listeners,domain,waf,challenge,admin,xdp}.rs`), `config/mod.rs` (`ConfigEngine`: `load`/`snapshot`/`save_local`) | sections in `config/{cache,edge,expr,feeds,notify,panel,threats,under_attack,xdp}.rs`; PG-backed config `config/postgres.rs`, `db_watch.rs` |
| Config validation | `config_check.rs` (`validate_config`) | |
| Disk layout | `layout.rs` (`DirectoryLayout`, `EXPECTED_BPF_MAPS`) | |
| Listeners, connections | `server/{mod,tcp,quic,connection,handler}.rs` | limits `server/limits.rs`, client IP `forwarded.rs`, PROXY proto `proxy_protocol.rs` |
| WAF pipeline | `waf/mod.rs` (`WafEngine`, `WafRule` trait) | layers: `network, path, inject, lfi, antibot, rate_limit, expression, scan, under_attack, trust` |
| Challenges (PoW, captcha, clearance cookie) | `challenge/{mod,pow,clearance,web}.rs`, `challenge/captcha/` | |
| Reverse proxy, upstream pools, WS | `proxy/{mod,pool,upstream,websocket,body_limit}.rs` | health: `uptime/` |
| Cache, compression | `optimization/{mod,cache,disk,gzip}.rs` | |
| Edge CORS / headers | `edge/{cors,headers}.rs` | |
| Static hosting, error pages | `static_host/`, `error_pages/` | |
| TLS, ACME, JA4 | `tls/{cert,acme,renewal,policy,ja4}.rs` | |
| Bans (manual), threats reporting | `bans/`, `threats/` | |
| IP sets, feeds (countries, ASNs) | `ipset/`, `feeds/{mod,fetch,countries,asn,cron}.rs` | |
| User-Agent sets (bot categories) | `agents/{mod,pattern,normalize}.rs`, sources `feeds/agents.rs`, panel `panel/agents.rs` + `js/views/agents.js` | built-in data `agents/builtin/*.txt` from `tools/agent_sets.py`; loaded inside the IP set snapshot |
| Under Attack mode | `under_attack/mod.rs` | |
| Attack response (link, carpet bombing, escalation, provider, shared bans) | `defense/mod.rs` (one tick a second), `defense/{link,carpet,escalation,mitigation,http,shared_bans}.rs`, `defense/bgp/` (announcing-only speaker) | config `config/defense.rs`, counters `xdp/destinations.rs`, panel `panel/defense.rs` + `js/views/defense.js`, relay `cluster/manager/relay.rs` |
| Rule test (what the filters would do with a described request) | `rule_test.rs`, panel `panel/rule_test.rs` + `js/views/ruletest.js`, one SYN through XDP `xdp/probe.rs` | runs as a dry run (`RequestContext::is_dry_run`): WAF code that counts, logs or bans has to respect it |
| Saved rule tests, change preview on recent traffic | `replay.rs` (RAM sample, `begin`/`finish` in `server/handler.rs`), `config/rule_tests.rs`, panel `panel/rule_checks.rs` + `js/views/domain/impact.js`, worker `cluster/worker/replay.rs` | secrets are redacted before anything is kept |
| GraphQL limits, gRPC proxying | `graphql/{mod,query}.rs`, `proxy/grpc.rs` (`grpc_stream` in `proxy/pool.rs`) | config `config/{graphql,grpc}.rs`, panel `js/views/domain/protocols.js` |
| High availability (VRRP via keepalived, anycast, drain) | `defense/ha.rs`, config `config/ha.rs`, CLI `ditchddos ha` in `operate.rs`, alerts `notify/notifier/alerts/ha.rs` | lab scenarios `vrrp`, `anycast` |
| Fuzz targets | `fuzzing.rs` (`TARGETS`), runner `fuzz/` | a new parser of outside input gets a target and a seed |
| XDP control from L7 | `xdp/{mod,manager,synproxy,quic,offload,sys}.rs`, `xdp/maps/` | raw bpf() in `sys.rs`; `maps/`: `abi` (ABI mirrors, constants), `bans`, `cidr`, `limits` (presets, limits, guard), `proxy` (SYN proxy, QUIC), `stats`, `control` (`XdpControl`); `XdpMaps` in `maps/mod.rs` |
| Telemetry (PostgreSQL) | `telemetry/{mod,worker,store,aggregate,event}.rs` | |
| Notifications | `notify/{mod,notifier,detect}.rs` | channels `discord, ntfy, smtp, plain`; `reports.rs` |
| Metrics (Prometheus) | `metrics/{mod,server,catalog}.rs` | |
| Cluster (panel ↔ workers) | `cluster/{client,wire,files}.rs`, `cluster/manager/{mod,sync,calls}.rs`, `cluster/worker/` (`router.rs` + one file per area) | `/cluster/v1/` |
| Panel backend | `panel/mod.rs` (`PanelServer`), `panel/api.rs` (router `signed_in_route` → `<area>_route` in each area file) | one module per area: `auth, signin, account, tokens, totp, passkeys, webauthn, capabilities, domains, ipsets, bans, feeds, xdp, …` |
| Panel frontend | `panel/assets/js/main.js` (router), `api.js` (client), `ui.js`/`dom.js` (widgets) | views in `js/views/`, domain pages in `js/views/domain/`; search `js/search.js` (list new pages and tasks there), rule names in plain words `js/explain.js` (add new rule ids), simple/expert view `fold()`/`advanced()` in `ui.js`; embedded via `panel/assets.rs` `FILES` |
| First-run setup | `setup/{mod,web,console,answers}.rs`, `setup/assets/` | |
| Control socket (local CLI → daemon) | `control.rs` | |
| i18n | `i18n.rs`, `ditchddos-l7/locales/*.json` (en source + cs da de es fr it nl pl ru sk sv) | |
| L3 datapath | `ditchddos-l3/src/ditchddos_kern.bpf.c`, shared ABI `ditchddos-l3/include/ditchddos_maps.h` | loader/CLI `ditchddos-l3/src/ditchddos_xdp.c` |
| Deploy | `ditchddos-l7/systemd/`, `ditchddos-l3/systemd/`, `ditchddos-l7/tests/deploy/` (KVM systemd + load tests) | examples `ditchddos-l7/examples/configs/`; `install.sh`, `.github/workflows/release.yml` |
| Process supervision | `supervise.rs` (`spawn_critical`, panic hook, systemd READY/watchdog) | |
| Emergency bypass | `emergency.rs` (`bypassed()`, marker `<base>/emergency-off`), console switch `scripts/ditchddos-emergency` | checked in `WafEngine` entry points, `apiguard::inspect_body`, `server/limits.rs`; L7 starts without XDP maps and notes `state/xdp-unavailable` |
| Installer | `install.sh` (repo root: install/update/repair/uninstall/status, SHA256 check) | CI `.github/workflows/ci.yml` (every pull request, or by hand), release `release.yml` (only builds, publishes `SHA256SUMS`) |

## Golden-path templates

| New … | Copy the pattern from |
|---|---|
| Panel API endpoint | handler `src/panel/under_attack.rs` (`impl Panel`, `#[serde(deny_unknown_fields)]` bodies, `Refusal` errors, activity log) + one arm in the area's `<area>_route` (a new area also gets a prefix arm in `signed_in_route` in `src/panel/api.rs`) |
| Config section | `src/config/threats.rs` (`#[serde(default, deny_unknown_fields)]`, explicit `Default`, secrets redacted in `Debug`), field on `DitchConfig`, checks in `config_check.rs` |
| WAF layer | `src/waf/network.rs` (`impl WafRule`), registered in `waf/mod.rs` |
| Cluster worker call | arm in `src/cluster/worker/router.rs`, handler in its area file under `cluster/worker/`, type in `cluster/wire.rs`, caller in `cluster/client.rs` |
| Notification channel | `src/notify/ntfy.rs`, wired in `notify/mod.rs` |
| PostgreSQL store | `src/panel/activity.rs` (`SCHEMA` const with `IF NOT EXISTS`, query timeouts, row caps) |
| Panel view | `src/panel/assets/js/views/activity.js`; register in `main.js` and `panel/assets.rs`; strings via `t()`/`tn()` + an entry in every non-English `locales/*.json` |
| Domain editor section | `src/panel/assets/js/views/domain/settings.js` via `views/domain/common.js` `domainEditor` |
| Unit test | in-file `#[cfg(test)] mod tests` (e.g. bottom of `src/config/threats.rs`) |
| Integration test (spawns binary) | `tests/sighup_reload.rs` ; panel API test: `tests/panel_reports.rs` |
| Benchmark | `benches/ipset_lookup.rs` + `[[bench]]` entry in `Cargo.toml` |
| BPF map | define in `ditchddos_kern.bpf.c`, ABI struct in `ditchddos_maps.h`, mirror in `src/xdp/maps/abi.rs`, add to `EXPECTED_BPF_MAPS` only if L7 cannot run without it (a map newer than the L3 object L7 may meet is opened with `open_if_pinned`, as `xdp_autoban_*`), list preallocated maps in `sized_maps` (`ditchddos_xdp.c`) and in the pin check of `tests/vm-guest.sh` |

## Conventions

- Errors: `thiserror` enum per module (`XdpError`, `ConfigError`, …); `anyhow` only in `main.rs`.
  Panel/worker handlers return `Result<_, Refusal>` (`server/admin.rs`) through `reply(...)`.
- Config is read lock-free: `engine.load()` (guard) or `engine.snapshot()` (`Arc<DitchConfig>`);
  changes go through `ConfigEngine` save paths, never by writing `config.json` directly.
- Imports: `crate::` paths inside the crate; tests/binary use `ditchddos_l7::` and the lib.rs re-exports.
- Visibility: smallest that works (`pub(super)` for panel handlers, `pub(crate)` across modules).
- Tests must stay cheap to compile and run: see "Keeping the tests cheap" in
  [docs/development.md](docs/development.md). A public entry point that starts a server returns a
  `BoxFuture`, not a plain `async fn`.
- Async: tokio; blocking file or map work goes in `spawn_blocking`. Logs: `tracing` with structured fields.
- Panel JS: plain ES modules, no build step, no framework, no HTML from strings (strict CSP), DOM via `dom.js` `el`.
- Comments: only reasons and constraints, never restatements. Prose style: full sentences, plain words.
- Never commit, push or tag unless asked; branch work happens on `major-changes`. There is no
  CHANGELOG: release notes are generated from pull requests; operator actions go into the upgrade
  notes.
- Plans, notes, scratch files and agent skills stay out of git (see `.gitignore`).
- Docs: the three README.md files stay short (what it does, install, basic use). The stack as a
  whole (architecture, getting started, development, releases) is in `docs/`; the full reference
  lives in `ditchddos-l7/docs/` (config, WAF, cache, feeds, monitoring, upgrade notes, load tests,
  panel API in `docs/api/` with `docs/api/openapi.yaml`) and `ditchddos-l3/docs/` (CLI, filters,
  firewall, SYN proxy, maps, tests). A new or changed panel/cluster route is documented on its API
  Markdown page, then `make openapi` regenerates `openapi.yaml` (`tools/openapi/generate.py`).

## Releases and upgrades between versions

Releases are SemVer tags `vMAJOR.MINOR.PATCH`; pushing one runs `.github/workflows/release.yml`
(no checks, only the x86_64 package on Ubuntu 22.04: `ditchddos-linux-x86_64.tar.gz`,
`ditchddos-l7-linux-x86_64`, `install.sh`, `update.sh`, `SHA256SUMS` and build provenance
attestations). CI runs on every pull request and holds only the basic checks: L3 build +
`datapath_test` (only when L3 changed), L7 clippy + tests (with PostgreSQL), `cargo audit`, the code map; KVM kernels, install-test,
shellcheck and `make audit` run locally before tagging. Set `version`
in `ditchddos-l7/Cargo.toml` to the tag first: the release job refuses a mismatch. `install.sh` (repo root) installs or updates a server from a
release: it checks `config.json` with the new binary (`check-config`), reloads `ditchddos-xdp@*`,
restarts `ditchddos`, and restores the old binaries if the check or the start fails.

Every change must upgrade in place from **any** earlier release of the same major version in one
step: a node on v1.0.0 that installs v1.2.6 skips every release in between, so a migration may never
assume the previous release was installed, and it has to be cumulative and idempotent. Concretely:

- **config.json** (`deny_unknown_fields` everywhere): a new key gets `#[serde(default)]` with a
  default that keeps the old behaviour. A renamed or reshaped key keeps accepting the old form
  (`#[serde(alias)]` or a legacy deserializer, as `mentions_or_legacy_role` in `config/notify.rs` or
  the `legacy` cache rule in `config/cache.rs`) and saves the new one. A removed key is still
  accepted and ignored or translated, never refused. Never change what an existing value means
  without translating old values on load. Migration happens when the file is loaded, so
  `check-config` passes on an old file; add a test that parses the old shape.
- **State files** under `state/` and other persisted JSON: read old formats or start fresh with a
  warning; a stale or unreadable state file must never stop the node.
- **PostgreSQL**: additive only (`CREATE … IF NOT EXISTS`, `ALTER TABLE … ADD COLUMN IF NOT EXISTS`,
  as `telemetry/store.rs`); data moves must be idempotent and safe to run again on every start.
- **BPF ABI** (`ditchddos_maps.h` ↔ `xdp/maps/abi.rs`): append fields or take `reserved` slots, never
  reorder; open maps newer than the oldest supported L3 object with `open_if_pinned`. L7 must start
  against the previous release's pinned maps, since a node may update L7 before reloading L3.
- **Cluster wire and panel API**: a panel and its workers run mixed versions during a rollout. New
  fields are optional, new behaviour is negotiated (as scoped pushes keep the legacy path in
  `cluster/scopes.rs`), and existing routes and token permissions keep working.
- **Upgrade notes**: anything an operator must do or check goes under `## Upgrade notes` in
  `ditchddos-l7/docs/upgrade-notes.md` as `To vX.Y.Z: …`. Downgrades are not supported once a newer binary has
  written new keys; the notes tell people to take a restore point first.

A breaking change that cannot follow these rules needs a new major version and a migration path in
the upgrade notes; ask the user before making one.

## Do not read unless the user asks (build output, data, tooling)

- `ditchddos-l7/target/`, `ditchddos-l3/build/` — build output
- `ditchddos-l7/Cargo.lock` — lockfile
- `ditchddos-l7/tests/data/` (binary corpora)
- `ditchddos-l7/src/waf/lfi_targets.txt` (data list), `ditchddos-l7/locales/*.json` (grep a key instead)
- `ditchddos-l7/src/panel/assets/vendor/` (fonts, icon CSS), `ditchddos-l7/src/panel/assets/css/panel.css` (3000 lines; grep a selector)
- `plan*.md`, `audit.md`, `security-review.md`, `optimization-review.md`, `sniffcat-api.md` — historical planning docs
- `.agents/`, `.claude/skills/`, `skills/`, `skills-lock.json` — tooling, not project code
- `.codemap/symbols.txt` in full — grep it, never read it whole
