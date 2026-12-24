# Installing, updating and packages

Everything `install.sh` does, prebuilt packages for small servers, and how releases are built.

Back to the [ditchddos-l7 README](../README.md).

## Installing, updating and removing

On an x86_64 server with systemd and glibc 2.35 or newer (Debian 12, Ubuntu 22.04, RHEL 9 and later):

```sh
curl -fsSL https://sh.rewindinity.dev/ditchddos.sh | sudo bash
```

That address fetches `install.sh` of the newest release and checks it against the release's
`SHA256SUMS` before running it; `curl -fsSL https://sh.rewindinity.dev | bash` shows a menu of
every rewindinity tool instead. The same script is attached to every release, with `update.sh`
(`install.sh update` in one word), so it also works without that site.

In a terminal, `install.sh` asks what to do: install, update, repair (install the same release
again over damaged files), uninstall, or show the status. A new installation asks which layers to
install, which interface the XDP filter goes on and whether to start everything, and shows the setup
link and token at the end. The same steps run without questions for automation:

```sh
sudo bash install.sh install --yes --interface eth0   # both layers, attached and started
sudo bash install.sh install --yes --l7-only          # L7 alone, not started
sudo bash install.sh update --yes                      # newest release; --version v1.2.0 for one
sudo bash install.sh repair --yes
sudo bash install.sh uninstall --yes                   # keeps /etc/ditchddos; --purge removes it
bash install.sh status
```

Without a terminal and without an action it installs, or updates what is installed, as before.
Every download comes over HTTPS from the GitHub release and is checked against its `SHA256SUMS`; a
package that does not match is refused. `--package FILE` installs a local package (with its
`SHA256SUMS` beside it) instead of downloading, and `--no-checksum` accepts a test build that has
no `SHA256SUMS`.

An update:

- saves `/etc/ditchddos` (without the IP lists feeds fetch again and the packet captures) to
  `/var/backups/ditchddos/`, keeping the last five copies;
- checks `config.json` with the new binary before restarting anything;
- reloads every running `ditchddos-xdp@IFACE` in place, then restarts `ditchddos` and watches it for
  20 seconds;
- if the check fails, or the node fails to start or restarts in those 20 seconds, puts the previous
  binaries, units and `config.json` back and starts the previous release again.

`--prerelease` takes the newest release even when it is a beta (while no stable release exists, the
newest beta is taken anyway), and `--force` installs the requested release even when it is the
installed one. Without `--version`, an update never goes back: a node on a pre-release stays on it
until a newer release is out.

While the repository is private, pass a GitHub token that can read it; the script then fetches the
release files through the API:

```sh
export GITHUB_TOKEN=github_pat_…
curl -fsSL -H "Authorization: Bearer $GITHUB_TOKEN" \
    https://raw.githubusercontent.com/rewindinity/ditchddos/main/install.sh | sudo -E bash
```

The script sends the token to GitHub only, never to a mirror named in `DITCHDDOS_DOWNLOAD_BASE`.

`update.sh` runs the `install.sh` beside it only if nobody but root and you can write to that file and
its directory. Anywhere else, such as in `/tmp`, it downloads the latest one and checks it against
`SHA256SUMS`.

A release may be skipped: any newer release of the same major version updates in one step and
migrates the configuration when it loads it. An older release refuses keys a newer one has written,
so going back means restoring the copy the update saved, or a restore point from the panel. Read the
[upgrade notes](upgrade-notes.md) for anything an update asks you to check.

## Installing prebuilt binaries on a server

A small VPS does not need Rust or clang: build a package on a workstation and install it there.

```sh
# on the workstation, at the repository root
make package-container DISTRO=debian:12     # or debian:13, ubuntu:24.04: the server's distribution
scp packages/ditchddos-*-debian-12-x86_64.tar.gz vps:

# on the server
tar xzf ditchddos-*-debian-12-x86_64.tar.gz && cd ditchddos-*-debian-12-x86_64
sudo make install            # or install-l7 on a host without XDP, install-l3 for the filter only
sudo systemctl enable --now ditchddos-xdp@eth0 ditchddos
```

- `package-container` builds inside a container (podman or docker) of the server's distribution,
  because a binary needs a glibc at least as new as the one it was built against: a binary built on
  Arch or Fedora will not run on Debian or Ubuntu LTS. When the workstation runs the same
  distribution as the server, `make package` builds directly on it.
- libbpf is linked into `ditchddos-xdp`, so the server needs only libelf and zlib, which most
  installs already have (otherwise `apt install libelf1 zlib1g`, or `libelf1t64` on Debian 13 and
  Ubuntu 24.04).
- The package's `make install` checks with `ldd` that the binaries run on the server and stops
  before copying anything if they do not. It sets up the service account, units and
  `/etc/ditchddos` exactly as a build from source does.
- `PREFIX` is compiled into `ditchddos-xdp`: pass the same `PREFIX=` to `make package` and to the
  install (`/usr/local` by default).
- The architecture must match too: build an `aarch64` server's package on an `aarch64` machine.

### Release builds

`.github/workflows/ci.yml` runs the basic checks: the L3 build and its datapath tests
(`BPF_PROG_TEST_RUN` in the runner's kernel), L7 clippy, tests and PostgreSQL tests, and `cargo audit`.
It runs on every pull request; to check a branch without a pull request, start
it by hand (Actions → CI → Run workflow). Pushing a tag such as `v1.2.0` runs `.github/workflows/release.yml`,
which does not repeat those checks (tag a commit whose CI is green), builds on Ubuntu 22.04 and attaches the
result to the tag's GitHub release. The tag must match `version` in `ditchddos-l7/Cargo.toml`. The binaries need
glibc 2.35 or newer: Debian 12, Ubuntu 22.04, RHEL 9 and later.

- `ditchddos-linux-x86_64.tar.gz`, the package above with both layers, installed with
  `sudo make install` (`PREFIX=/usr/local`); its `VERSION` file names the release;
- `ditchddos-l7-linux-x86_64`, the L7 binary alone;
- `install.sh` and `update.sh`, the installer of that release and a shortcut for `install.sh update`;
- `SHA256SUMS`, the checksums of the files above, and build provenance attestations
  (`gh attestation verify FILE --repo rewindinity/ditchddos`).

Releases before the rename carried the tag in the file names (`ditchddos-<tag>-linux-x86_64.tar.gz`);
`install.sh --version` still finds those.

A tag with a hyphen (`v1.2.0-rc.1`) makes a pre-release. Other architectures build from source.
Everything else runs locally before tagging, on the commit that gets the tag:

```sh
ditchddos-l3/tests/fetch-kernels.sh ~/.cache/ditchddos-kernels   # Debian 12 and Ubuntu 24.04 kernels
KERNEL=… MODULES=… OBJECT=ditchddos-l3/build/ditchddos_kern.o ditchddos-l3/tests/vm-test.sh
ditchddos-l7/tests/deploy/install-test.sh
shellcheck install.sh scripts/* && make -C ditchddos-l7 audit
```

The BPF object is reproducible, so the one the release builds with the same clang has the same
SHA-256 (printed in the release log) as the one `vm-test.sh` loaded.

Releases are not signed: what a server trusts is the GitHub repository and its HTTPS, so keep the
account behind two-factor sign-in and let only maintainers push `v*` tags. A release can be checked
by hand with `sha256sum -c --ignore-missing SHA256SUMS`.
