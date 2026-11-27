# Building, installing and reloading the filter

Build requirements, what `make install` puts where, access for the L7 service, and reloads.

Back to the [ditchddos-l3 README](../README.md).

## Build

Needs clang 18 or newer, make, the libelf and zlib headers (`libelf-dev zlib1g-dev` on Debian and
Ubuntu) and Linux 6.1 or newer. clang 14 to 17, the default on Debian 12 and Ubuntu 22.04, make an
object whose call chain needs 544 bytes of stack, which the 6.1 verifier refuses, so `make` picks
the newest `clang-NN` it finds and stops with a message when it is older than 18
(`ALLOW_OLD_CLANG=1` overrides that). `sudo scripts/install-clang.sh` installs clang 18 from the
distribution where it has one (Ubuntu 24.04, Debian 13) and from apt.llvm.org otherwise, after
checking the key's fingerprint. The object is reproducible: the same source and clang give the same
bytes in any directory, so the object a release builds can be compared with the one tested on 6.1 and 6.8. `make` links the system libbpf when it is 1.3 or newer, and otherwise downloads
libbpf 1.5.0 once, checks its SHA-256 and links it statically; `LIBBPF=system` or `LIBBPF=bundled`
overrides the choice.

| Kernel | Tested on | What runs |
| --- | --- | --- |
| 6.1 – 6.5 | Debian 12 (6.1.0-50) | Everything except cookie completion: the SYN proxy runs `budget_only`, its TC programs attach through clsact |
| 6.6 – 6.8 | Ubuntu 24.04 (6.8.0-149) | The same, with tcx |
| 6.9 or newer | Arch (7.2), Ubuntu 24.04 HWE | Everything, including SYN cookie completion |

Older kernels are untested. `tests/vm-test.sh` boots any of them, see [Tests](testing.md).

```sh
make
sudo make install                          # PREFIX=/usr/local by default
sudo systemctl enable --now ditchddos-xdp@eth0
```

`NOBUILD=1 make install` installs what is already in `BUILD` (default `build/`) without compiling,
after checking that the binary runs on this host and was built for the same `PREFIX`; prebuilt
packages from `make package` at the repository root install this way, with libbpf linked in
statically (`LIBBPF=bundled`).

`make install` puts `ditchddos-xdp` in `$(PREFIX)/bin`, the BPF object in `$(PREFIX)/lib/ditchddos/`
and `ditchddos-xdp@.service` in `/etc/systemd/system`. The object path is compiled into the tool, so a
different `PREFIX` needs it at build time too. The object stays out of `/etc/ditchddos`, which the L7
service account can write, because root loads it into the kernel.

The unit is a template: enable one instance per interface. Each instance starts before the network is
configured, follows its interface (`BindsTo=` the device), and is required by `ditchddos.service`, so
the L7 backend starts after it. Without an instance, L7 depends on nothing here.

```sh
systemctl reload ditchddos-xdp@eth0        # attaches again: swaps the program in place, no gap
systemctl stop ditchddos-xdp@eth0          # detaches eth0, and stops ditchddos.service with it
```

## Access for the L7 service

Pins are created `0600` for root, and opening one needs read and write permission on it. When a
`ditchddos` group exists (the L7 `make install` creates it), `attach` gives that group the pin
directory (`0750`) and every map pin (`0660`), and adds search permission for others to the bpffs root,
which systemd mounts `0700`. The `link_*` and `tc_*` pins stay `0600`, because opening a link is
enough to detach it. `prog_xdp_filter`, the attached program, is a group pin like the maps: it
cannot attach or detach anything without `CAP_NET_ADMIN`, and L7's protection check runs crafted
packets through it with `BPF_PROG_TEST_RUN`, which only moves the counters and buckets the group
can already write. `-g GROUP` names another group. Created the group after attaching? Attach
again, or `systemctl reload ditchddos-xdp@IFACE`.

## Reloading

Running `attach` again swaps the program in place without a gap; under systemd that is
`systemctl reload`, while `restart` detaches first. The maps live in bpffs, so they are empty after a
reboot. A filter from before the trie pairs is upgraded the same way: `attach` adds the new maps and
keeps the loaded prefixes. If a build changes a map definition, `attach` refuses the old pins: remove
`/sys/fs/bpf/ditchddos`, attach again and restart the L7 backend, which holds descriptors to the old
maps and reports `enforced: false` until then. L7 also reports `enforced: false` while any up
interface with an address has no XDP program, and keeps enforcing in L7 for that time.
