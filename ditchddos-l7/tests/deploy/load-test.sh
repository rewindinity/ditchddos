#!/usr/bin/env bash
# Boots a protected target and an attacker as two KVM guests joined by a private link, floods the
# target phase by phase, and prints a table of what the attacker achieved and what it cost the
# target. Needs /dev/kvm, hping3 on this host (the attacker borrows the host's root) and no root.
# LOAD_TEST_LOGS=DIR keeps both consoles; SECONDS_PER_PHASE shortens or lengthens each phase.
# The Under Attack phase probes with the Playwright Chromium in ~/.cache, or CHROME, when there is one.
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/vm-lib.sh"
command -v hping3 >/dev/null || { echo "hping3 is needed" >&2; exit 1; }

build_sources
cargo build --quiet --release --locked --manifest-path "$l7/Cargo.toml" --example loadgen
work=$(mktemp -d)
cleanup() {
	if [ -s "$work/target.pid" ]; then kill "$(cat "$work/target.pid")" 2>/dev/null || true; fi
	rm -rf "$work"
}
trap cleanup EXIT

stage_sources "$work/target"
stage_test_unit "$work/target" "$deploy/guest-target.sh"
build_initramfs "$work" "$work/target" "$work/target.zst"

mkdir -p "$work/attacker/opt/ditchddos/bin"
cp "$l7/target/release/examples/loadgen" "$work/attacker/opt/ditchddos/bin/"
stage_test_unit "$work/attacker" "$deploy/guest-attacker.sh"
cp "$deploy/browser-probe.mjs" "$work/attacker/opt/ditchddos/test/"
chrome=${CHROME:-$(find "$HOME/.cache/ms-playwright" -path '*chrome-linux64/chrome' 2>/dev/null | sort | tail -n 1)}
printf 'SECONDS_PER_PHASE=%s\nCHROME=%s\n' "${SECONDS_PER_PHASE:-20}" "$chrome" \
	>"$work/attacker/opt/ditchddos/test/env"
build_initramfs "$work" "$work/attacker" "$work/attacker.zst"

port=$((20000 + RANDOM % 20000))
link() {
	local endpoints="local.type=inet,local.host=127.0.0.1,local.port=$1"
	endpoints+=",remote.type=inet,remote.host=127.0.0.1,remote.port=$2"
	echo "-netdev dgram,id=n0,$endpoints -device virtio-net-pci,netdev=n0,mac=$3"
}

# shellcheck disable=SC2046
VM_TIMEOUT=1800 run_guest "$work" target "$work/target.zst" "${TARGET_CPUS:-4}" 4096 \
	$(link "$port" $((port + 1)) 52:54:00:00:00:01) >/dev/null &
# shellcheck disable=SC2046
VM_TIMEOUT=1800 run_guest "$work" attacker "$work/attacker.zst" 4 3072 \
	$(link $((port + 1)) "$port" 52:54:00:00:00:02) |
	grep --line-buffered -E '^(PHASE|RESULT|PROBE|NOTE|ATTACKER)' || true
kill "$(cat "$work/target.pid")" 2>/dev/null || true
wait

if [ -n "${LOAD_TEST_LOGS:-}" ]; then
	mkdir -p "$LOAD_TEST_LOGS"
	cp "$work/target.log" "$work/attacker.log" "$LOAD_TEST_LOGS/"
fi
grep -q '^ATTACKER done' "$work/attacker.log"
python3 "$deploy/load-summary.py" "$work/target.log" "$work/attacker.log"
