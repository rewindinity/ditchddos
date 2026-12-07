# Building and installing L7 from source

How to build the L7 binary, what `make install` sets up, and how the systemd service behaves.

Back to the [ditchddos-l7 README](../README.md).

## Build

Needs Rust 1.95 or newer (`rust-version`; CI and releases build with 1.100.0) and a C toolchain for
`ring`.

```sh
make                 # cargo build --profile release (or lowmem) --locked
cargo test           # the PostgreSQL tests are #[ignore]d without a server
```

`compose.yaml` runs a development PostgreSQL on `127.0.0.1:5432` and `[::1]:5432` for those tests:

```sh
docker compose up -d --wait
DITCHDDOS_TEST_POSTGRES_URL=postgres://ditch:ditch@127.0.0.1/ditch \
    cargo test --test telemetry_postgres --test panel_postgres --test config_database -- --ignored
docker compose down          # add -v to drop the data volume
```

`tests/postgres_tls.rs` checks `sslmode` handling against a server with TLS. The `tls` profile runs one
on `127.0.0.1:5433`, with a certificate that names only `pg.test`, signed by a throwaway CA the script
writes to `target/postgres-tls/`:

```sh
tests/postgres-tls-certs.sh
docker compose --profile tls up -d --wait postgres-tls
DITCHDDOS_TEST_POSTGRES_TLS_PORT=5433 DITCHDDOS_TEST_POSTGRES_TLS_CA=$PWD/target/postgres-tls/ca.pem \
    cargo test --test postgres_tls -- --ignored
docker compose --profile tls down
```

The same URL works as `telemetry.postgres_url` or `database_config_url` for a local node. A panel does not push a
`telemetry.postgres_url` that logs in with the same role and password as its `database_config_url`
to its workers, since that role may rewrite any node's `ditch_configs` row; give workers a telemetry
role of their own. A `ditch_configs` row never changes a node's `telemetry.postgres_url`.

Release builds use fat LTO and a single codegen unit, which take about six minutes on 24 cores and
several gigabytes of memory. Below 4 GiB of RAM, `make` builds the `lowmem` profile instead (thin
LTO, 16 codegen units) into `target/lowmem/`; `PROFILE=release` or `PROFILE=lowmem` overrides the
choice. On a 1 or 2 GB VPS add swap as well, or set `CARGO_BUILD_JOBS=1`.

Build on the system that runs the node, or in a container of the same distribution: a binary built
on a newer distribution needs a newer glibc than Debian or Ubuntu LTS ship. Supported targets are
Debian 12 and 13 and Ubuntu 24.04 or newer; the [L3 README](../../ditchddos-l3/README.md) lists what each kernel supports.

## Install

```sh
make -C ../ditchddos-l3 && sudo make -C ../ditchddos-l3 install   # skip on an L7-only host
make && sudo make install
sudo systemctl enable --now ditchddos-xdp@eth0                  # the uplink; skip without XDP
sudo systemctl enable --now ditchddos
journalctl -u ditchddos                                         # the setup URL on a first start
sudo cat /etc/ditchddos/setup-token                             # and the token it asks for
```

`make install` (with `PREFIX=/usr/local` and `CONFDIR=/etc/ditchddos` by default):

- puts `ditchddos` in `$(PREFIX)/bin` and `ditchddos.service` in `/etc/systemd/system`;
- creates the `ditchddos` system account and group through `/etc/sysusers.d/ditchddos.conf`
  (`useradd` where there is no `systemd-sysusers`);
- creates `/etc/ditchddos` (`0750`) and hands it and everything in it to that account.

`make` builds as the invoking user, and `sudo make install` only copies, unless the binary is missing.
`DESTDIR=` stages an installation and skips the account, ownership and `daemon-reload` steps.
`NOBUILD=1` never runs cargo: it installs `BIN` (default `target/<profile>/ditchddos`) as it is,
after `ldd` has confirmed that it runs on this host, which is how prebuilt packages install
(`make package` at the repository root; see
[Installing prebuilt binaries](installing.md#installing-prebuilt-binaries-on-a-server)).
`TARGET_DIR` moves cargo's output directory.
`make audit` checks the locked dependencies against the RustSec advisories with `cargo audit` and
`cargo deny` (`deny.toml`), which have to be installed first.

### The service

`ditchddos.service` runs as `ditchddos` with `CAP_NET_BIND_SERVICE` for ports 80 and 443 and `CAP_BPF`
for the maps, and nothing else; `NoNewPrivileges` keeps it that way. The file system is read-only
except `/etc/ditchddos` and `/sys/fs/bpf/ditchddos`, `/home` is read-only, `/tmp` is private, and the
usual kernel, namespace and system call restrictions apply (`systemd-analyze security` rates it 2.0).
For static sites and custom certificates this means:

- files must be readable by `ditchddos`, and a static root must not be under `/tmp`;
- a site that writes somewhere needs that path added with
  `systemctl edit ditchddos` → `[Service]` `ReadWritePaths=/srv/uploads`.

`systemctl reload ditchddos` sends `SIGHUP`, which rereads `config.json`, the `.cidr` sets, manual bans
and error pages, and keeps the running configuration when the new one fails the checks. Bind
addresses and the role need a restart.

The unit is `Type=notify`: the node reports ready once its listeners are bound (or while the
first-run setup waits), and pings `WatchdogSec=30s` from its async runtime. A runtime that stops
scheduling, or a panic in a task the node cannot work without (a listener, the XDP and ban sync,
ACME renewal, feeds, the attack detector, the firewall confirmation), shuts it down with a failure,
and `Restart=on-failure` starts it again. Other panics, such as one in a single connection, are
logged and counted in `ditchddos_panics_total`.

Enabling `ditchddos-xdp@IFACE` adds `Wants=` and `After=` on that instance to `ditchddos.service`, so
L7 starts once the filter is attached. It also starts, and serves, when the filter cannot attach (a
kernel whose verifier refuses the object, a driver that refuses XDP in every mode, or the emergency
switch across a reboot): L7 then logs an error, rejects banned clients itself, leaves the XDP
features off, and reports `ditchddos_xdp_enforced 0`, which raises the "XDP is not filtering" alert.
Once the instance attaches, it restarts L7 so that L7 takes the maps; an L7 that already holds them
keeps running. Stopping an instance detaches the filter and leaves L7 running. Use `systemctl reload
ditchddos-xdp@IFACE` to load a new BPF object without detaching. With no instance enabled there is no
dependency, which is what an L7-only node wants.

### Commands run as root

`ditchddos setup` and `ditchddos admin …` switch to the owner of the base directory before writing,
so the files they create stay readable by the service. Files named on their command line, such as
`--admin-password-file`, are still read with root's rights.
