#!/usr/bin/env bash
# Installs both halves with their real `make install` targets in a guest running systemd, then checks
# the units, the service account, its capabilities and its access to the pinned maps. Needs /dev/kvm,
# a readable kernel image and no root.
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/vm-lib.sh"

build_sources
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
stage_sources "$work/stage"
stage_test_unit "$work/stage" "$deploy/guest-systemd.sh"
build_initramfs "$work" "$work/stage" "$work/initramfs.zst"

run_guest "$work" guest "$work/initramfs.zst" 2 2048 \
	-netdev user,id=n0,restrict=on -device virtio-net-pci,netdev=n0
grep -q '^VM_RESULT=0$' "$work/guest.log"
