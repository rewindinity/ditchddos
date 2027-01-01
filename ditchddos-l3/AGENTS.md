# AGENTS.md: ditchddos-l3

The XDP/eBPF layer of DitchDDoS: the BPF program `src/ditchddos_kern.bpf.c`, the loader and CLI
`src/ditchddos_xdp.c` (`ditchddos-xdp`, libbpf), and the map ABI shared with L7 in
`include/ditchddos_maps.h`. **Read the repository's [AGENTS.md](../AGENTS.md) first**: the code map
rules (run `make map` at the repo root before and after a task), the upgrade rules and the
conventions there apply here too. This file only adds what is specific to L3.

## Commands (from the repository root)

| Task | Command |
|---|---|
| Build object and loader | `make -C ditchddos-l3` |
| Datapath tests (`BPF_PROG_TEST_RUN`, needs root or CAP_BPF) | `make -C ditchddos-l3 test` |
| Real kernels in KVM (~3 min, no sudo) | `ditchddos-l3/tests/vm-test.sh` |
| Distribution kernels | `ditchddos-l3/tests/fetch-kernels.sh DIR`, then `OBJECT=… KERNEL=… MODULES=… ditchddos-l3/tests/vm-test.sh` |
| Refresh the code map | `make map` |

## Rules

- **The verifier is the judge.** Every change must load on the oldest supported kernel (6.1, see
  [README.md](README.md#kernel-support)); run `vm-test.sh` before declaring a datapath change done.
- **ABI**: `include/ditchddos_maps.h` is mirrored in `ditchddos-l7/src/xdp/maps/abi.rs`. Append
  fields or use `reserved` slots, never reorder or resize; L7 must keep working against the
  previous release's pinned maps. New maps: follow the "BPF map" golden path in the root AGENTS.md.
- The build is reproducible (same commit and clang give the same object); keep it so: no
  timestamps or host paths in the object.
- Per-packet cost matters: no unbounded loops, keep map lookups per packet minimal, and measure
  with the datapath tests.
- Docs for operators: `docs/` here (CLI, filters, firewall, SYN proxy and QUIC, maps, building,
  testing). Update the matching page with every user-visible change.
