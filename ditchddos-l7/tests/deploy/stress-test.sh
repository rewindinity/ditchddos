#!/usr/bin/env bash
# Extended stress run, the acceptance gate of plan.md S12: a target installed with `make install`
# and XDP on its link, an attacker driving `stresskit`, `loadgen` and hping3, and three probes of a
# real visitor (HTTP/1.1, HTTPS, HTTP/3), each from its own address. About 35 minutes.
#
#   WORK=/path/to/empty/dir tests/deploy/stress-test.sh
#   START_AT=botnet-cache-bust SOAK_SECONDS=60 tests/deploy/stress-test.sh   # resume at a phase
#   KERNEL=... MODULES=... tests/deploy/stress-test.sh                       # a distro kernel
#
# Needs /dev/kvm and hping3, and no root. Exits non-zero when a criterion of stress-summary.py
# fails; the per-phase table and the logs stay in WORK.
set -euo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=vm-lib.sh
source "$here/vm-lib.sh"
command -v hping3 >/dev/null || { echo "hping3 is needed in the attacker guest" >&2; exit 1; }

# A run of its own: an earlier run's cleanup must never kill this run's guests.
work=${WORK:-$(mktemp -d "${TMPDIR:-/tmp}/ditchddos-stress.XXXXXX")}
rm -rf "$work"
mkdir -p "$work"
cleanup() {
	for name in target attacker; do
		if [ -s "$work/$name.pid" ]; then kill "$(cat "$work/$name.pid")" 2>/dev/null || true; fi
	done
}
trap cleanup EXIT

build_sources
cargo build --quiet --release --locked --manifest-path "$l7/Cargo.toml" --example stresskit \
	--example loadgen

stage_sources "$work/target"
stage_test_unit "$work/target" "$here/stress-target.sh"
cp "$here"/stress-{origin.py,control.py,control.sh} "$work/target/opt/ditchddos/test/"
build_initramfs "$work" "$work/target" "$work/target.zst"

mkdir -p "$work/attacker/opt/ditchddos/bin"
cp "$l7/target/release/examples/"{loadgen,stresskit} "$work/attacker/opt/ditchddos/bin/"
stage_test_unit "$work/attacker" "$here/stress-attacker.sh"
printf 'SECONDS_PER_PHASE=%s\nSOAK_SECONDS=%s\nSTART_AT=%s\n' "${SECONDS_PER_PHASE:-25}" \
	"${SOAK_SECONDS:-300}" "${START_AT:-}" >"$work/attacker/opt/ditchddos/test/env"
build_initramfs "$work" "$work/attacker" "$work/attacker.zst"

port=$((20000 + RANDOM % 20000))
link() {
	local endpoints="local.type=inet,local.host=127.0.0.1,local.port=$1"
	endpoints+=",remote.type=inet,remote.host=127.0.0.1,remote.port=$2"
	echo "-netdev dgram,id=n0,$endpoints -device virtio-net-pci,netdev=n0,mac=$3"
}
# shellcheck disable=SC2046
VM_TIMEOUT=3600 run_guest "$work" target "$work/target.zst" "${TARGET_CPUS:-4}" \
	"${TARGET_MEM:-4096}" $(link "$port" $((port + 1)) 52:54:00:00:00:01) >/dev/null &
target_job=$!
# shellcheck disable=SC2046
VM_TIMEOUT=3600 run_guest "$work" attacker "$work/attacker.zst" 6 8192 \
	$(link $((port + 1)) "$port" 52:54:00:00:00:02) >/dev/null || true
# The target prints its final report and powers off after the attacker's `done`.
for _ in $(seq 1 120); do
	grep -q 'FINAL done' "$work/target.log" 2>/dev/null && break
	sleep 1
done
sleep 3
cleanup
wait "$target_job" 2>/dev/null || true

status=0
python3 "$here/stress-summary.py" "$work/target.log" "$work/attacker.log" | tee "$work/summary.md" ||
	status=$?
echo "logs and summary in $work"
exit "$status"
