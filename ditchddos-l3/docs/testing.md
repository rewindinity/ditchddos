# Tests

Packet checks through BPF_PROG_TEST_RUN, the KVM harness, distribution kernels and upgrades.

Back to the [ditchddos-l3 README](../README.md).

`sudo make test` runs packet checks through `BPF_PROG_TEST_RUN`. `tests/vm-test.sh` needs no root: it
boots the host kernel under KVM with its own throwaway network and runs those checks, the CLI, the
Rust map tests, the real L7 binary against live traffic, the emergency switch, and attaches to two
`virtio_net` devices on QEMU user networks isolated with `restrict=on`.

To test a distribution kernel, unpack its packages and point the harness at them. Ubuntu needs
`linux-image-unsigned-*` and `linux-modules-*`, Debian `linux-image-*-amd64`. Checks a kernel cannot
pass (cookies before 6.9, tcx before 6.6) are skipped there, and the older behaviour is checked
instead. `VM_SMP` and `VM_MEM` (MiB) set the guest's CPUs and memory, and with them the table sizes.

```sh
KERNEL=<dir>/boot/vmlinuz-<ver> MODULES=<dir>/lib/modules/<ver> tests/vm-test.sh
VM_SMP=3 tests/vm-test.sh
```

The packet checks end with random and broken packets under several configurations: each gets a verdict,
a passed one is unchanged, and a banned source never passes. `FUZZ_FRAMES` sends more than the default
100,000 per configuration, and `FUZZ_SEED` other ones:

```sh
VM_ONLY=datapath FUZZ_FRAMES=1000000 FUZZ_SEED=7 tests/vm-test.sh
```

`PREVIOUS_L3` adds an upgrade check: the previous release's loader and object attach first and write a
ban, then this build must attach over their pins and keep the ban. Point it at a built copy:

```sh
git archive <previous-tag> ditchddos-l3 | tar -x -C /tmp/prev && make -C /tmp/prev/ditchddos-l3
PREVIOUS_L3=/tmp/prev/ditchddos-l3 tests/vm-test.sh
```
