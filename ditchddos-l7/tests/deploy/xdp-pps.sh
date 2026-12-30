#!/usr/bin/env bash
# XDP packet rates without the inter-guest link, which carries only about 260k pps: kernel pktgen in
# a guest sends over a four-queue veth into the filter. One RESULT line per scenario: passed, a
# prefix ban, amplification, a single source, a 1M-entry set. About 5 minutes; needs /dev/kvm.
set -euo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=vm-lib.sh
source "$here/vm-lib.sh"
work=${WORK:-$(mktemp -d "${TMPDIR:-/tmp}/ditchddos-pps.XXXXXX")}
rm -rf "$work"
mkdir -p "$work"
trap '[ -s "$work/pps.pid" ] && kill "$(cat "$work/pps.pid")" 2>/dev/null || true' EXIT
# Only the filter is measured, and a release build of L7 takes longer than the measurement.
make -s -C "$l3" all
mkdir -p "$work/pps/opt/ditchddos/src/ditchddos-l3"
cp -a "$l3"/{Makefile,include,src,systemd,build} "$work/pps/opt/ditchddos/src/ditchddos-l3/"
stage_test_unit "$work/pps" "$here/xdp-pps-guest.sh"
build_initramfs "$work" "$work/pps" "$work/pps.zst"
VM_TIMEOUT=900 run_guest "$work" pps "$work/pps.zst" "${CPUS:-4}" 4096 -nic none >/dev/null || true
grep -E '^(RESULT|NOTE|STATUS|VM_RESULT|XDP-PPS)' "$work/pps.log"
