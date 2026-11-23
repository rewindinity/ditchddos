# DitchDDoS

Anti-DDoS stack: `ditchddos-l3` (C, XDP/eBPF filter + libbpf loader) and `ditchddos-l7` (Rust 2024
crate: WAF, reverse proxy HTTP/1.1/2/3, challenges, cache, ACME, management panel, cluster API).
L7 opens L3's pinned maps under `/sys/fs/bpf/ditchddos` and writes bans/presets there.

## STRICT TOKEN-SAVING PROTOCOL

1. **No blind exploration.** Never run broad `find`, `ls -R`, `tree` or unscoped `grep -r` to learn
   the structure. Everything structural is in this file and in `.agent/`.
2. **Map first.** Route with the table below, then `grep -n <symbol>` in `.agent/signatures.md`
   (every pub item with `Lnn` line numbers) or `.agent/schema_summary.md` (SQL tables, all HTTP
   routes with handler names, config.json serde tree, disk layout, BPF maps/structs/presets). Then
   read only that line range of the source with `Read offset/limit`. Never read a whole 1000+ line
   file (model.rs, maps.rs, api.rs, notifier.rs, cache.rs, panel_api.rs, the BPF .c files).
3. **Golden path cloning.** Before adding a feature, read only the golden-path file for that layer.
4. **Self-maintenance.** After adding or renaming modules, pub items, routes, config fields, tables
   or BPF maps, run `make map` (= `python3 .agent/update_map.py`) before finishing.

## Commands (run from `ditchddos-l7/` unless noted)

| Task | Command |
|---|---|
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
| Release / audit | `make` ; `make audit` (cargo-audit + cargo-deny) |
| L3 build | `make -C ditchddos-l3` (repo root) |
| L3 real kernel | `ditchddos-l3/tests/vm-test.sh` (KVM, no sudo, ~40 s; runs datapath, CLI, `tests/xdp_pinned.rs`) |
| Regenerate maps | `make map` (repo root) |

## Domain routing (paths under `ditchddos-l7/src/` unless noted)

| Domain | Entry | Notes |
|---|---|---|
| Startup, runtime wiring | `main.rs`, `lib.rs` (`RuntimeContext::bootstrap`) | lib.rs re-exports the public API |
| CLI flags, subcommands | `cli.rs` | `Command`, `OperatingMode` |
| Config model / engine | `config/model.rs` (`DitchConfig`), `config/mod.rs` (`ConfigEngine`: `load`/`snapshot`/`save_local`) | sections in `config/{cache,edge,expr,feeds,notify,panel,threats,under_attack,xdp}.rs`; PG-backed config `config/postgres.rs`, `db_watch.rs` |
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
| XDP control from L7 | `xdp/{mod,maps,manager,synproxy,quic,offload,sys}.rs` | raw bpf() in `sys.rs` |
| Telemetry (PostgreSQL) | `telemetry/{mod,worker,store,aggregate,event}.rs` | |
| Notifications | `notify/{mod,notifier,detect}.rs` | channels `discord, ntfy, smtp, plain`; `reports.rs` |
| Metrics (Prometheus) | `metrics/{mod,server,catalog}.rs` | |
| Cluster (panel ↔ workers) | `cluster/{manager,client,worker,wire,files}.rs` | `/cluster/v1/` |
| Panel backend | `panel/mod.rs` (`PanelServer`), `panel/api.rs` (router `signed_in_route`) | one module per area: `auth, account, tokens, totp, passkeys, webauthn, bans, feeds, xdp, …` |
| Panel frontend | `panel/assets/js/main.js` (router), `api.js` (client), `ui.js`/`dom.js` (widgets) | views in `js/views/`, domain pages in `js/views/domain/`; embedded via `panel/assets.rs` `FILES` |
| First-run setup | `setup/{mod,web,console,answers}.rs`, `setup/assets/` | |
| Control socket (local CLI → daemon) | `control.rs` | |
| i18n | `i18n.rs`, `ditchddos-l7/locales/*.json` (en source + cs da de es fr it nl pl ru sk sv) | |
| L3 datapath | `ditchddos-l3/src/ditchddos_kern.bpf.c`, shared ABI `ditchddos-l3/include/ditchddos_maps.h` | loader/CLI `ditchddos-l3/src/ditchddos_xdp.c` |
| Deploy | `ditchddos-l7/systemd/`, `ditchddos-l3/systemd/`, `ditchddos-l7/tests/deploy/` (KVM systemd + load tests) | examples `ditchddos-l7/examples/configs/` |

## Golden-path templates

| New … | Copy the pattern from |
|---|---|
| Panel API endpoint | handler `src/panel/under_attack.rs` (`impl Panel`, `#[serde(deny_unknown_fields)]` bodies, `Refusal` errors, activity log) + one arm in `signed_in_route` in `src/panel/api.rs` |
| Config section | `src/config/threats.rs` (`#[serde(default, deny_unknown_fields)]`, explicit `Default`, secrets redacted in `Debug`), field on `DitchConfig`, checks in `config_check.rs` |
| WAF layer | `src/waf/network.rs` (`impl WafRule`), registered in `waf/mod.rs` |
| Cluster worker call | arm in `src/cluster/worker.rs`, type in `cluster/wire.rs`, caller in `cluster/client.rs` |
| Notification channel | `src/notify/ntfy.rs`, wired in `notify/mod.rs` |
| PostgreSQL store | `src/panel/activity.rs` (`SCHEMA` const with `IF NOT EXISTS`, query timeouts, row caps) |
| Panel view | `src/panel/assets/js/views/activity.js`; register in `main.js` and `panel/assets.rs`; strings via `t()`/`tn()` + an entry in every non-English `locales/*.json` |
| Domain editor section | `src/panel/assets/js/views/domain/settings.js` via `views/domain/common.js` `domainEditor` |
| Unit test | in-file `#[cfg(test)] mod tests` (e.g. bottom of `src/config/threats.rs`) |
| Integration test (spawns binary) | `tests/sighup_reload.rs` ; panel API test: `tests/panel_reports.rs` |
| Benchmark | `benches/ipset_lookup.rs` + `[[bench]]` entry in `Cargo.toml` |
| BPF map | define in `ditchddos_kern.bpf.c`, ABI struct in `ditchddos_maps.h`, mirror in `src/xdp/maps.rs`, add to `EXPECTED_BPF_MAPS` only if L7 cannot run without it (a map newer than the L3 object L7 may meet is opened with `open_if_pinned`, as `xdp_autoban_*`), list preallocated maps in `sized_maps` (`ditchddos_xdp.c`) and in the pin check of `tests/vm-guest.sh` |

## Conventions

- Errors: `thiserror` enum per module (`XdpError`, `ConfigError`, …); `anyhow` only in `main.rs`.
  Panel/worker handlers return `Result<_, Refusal>` (`server/admin.rs`) through `reply(...)`.
- Config is read lock-free: `engine.load()` (guard) or `engine.snapshot()` (`Arc<DitchConfig>`);
  changes go through `ConfigEngine` save paths, never by writing `config.json` directly.
- Imports: `crate::` paths inside the crate; tests/binary use `ditchddos_l7::` and the lib.rs re-exports.
- Visibility: smallest that works (`pub(super)` for panel handlers, `pub(crate)` across modules).
- Async: tokio; blocking file or map work goes in `spawn_blocking`. Logs: `tracing` with structured fields.
- Panel JS: plain ES modules, no build step, no framework, no HTML from strings (strict CSP), DOM via `dom.js` `el`.
- Comments: only reasons and constraints, never restatements. Prose style: full sentences, plain words.
- Never commit unless asked; branch work happens on `major-changes`.

## Forbidden / high-token zones (do not read unless the user asks)

- `ditchddos-l7/target/`, `ditchddos-l3/build/` — build output
- `ditchddos-l7/Cargo.lock` — lockfile
- `ditchddos-deploy.tgz` (10 MB), `old/` (legacy prototype), `ditchddos-l7/tests/data/` (binary corpora)
- `ditchddos-l7/src/waf/lfi_targets.txt` (data list), `ditchddos-l7/locales/*.json` (grep a key instead)
- `ditchddos-l7/src/panel/assets/vendor/` (fonts, icon CSS), `ditchddos-l7/src/panel/assets/css/panel.css` (3000 lines; grep a selector)
- `plan*.md`, `audit.md`, `security-review.md`, `optimization-review.md`, `sniffcat-api.md` — historical planning docs
- `.agents/`, `.claude/skills/`, `skills/`, `skills-lock.json` — tooling, not project code
- `.agent/signatures.md` in full — grep it, never read it whole (≈3000 lines)
