#!/usr/bin/env bash
# The attack response against a provider that exists only in a KVM guest: namespaces hold an attacker,
# visitors and the provider's router with BIRD or GoBGP, joined to a DitchDDoS node by a 100 Mbit/s
# link that the attacks really fill. Every address and AS number is reserved for documentation,
# benchmarks or private use, and the guest has no network card. About 6 minutes; needs /dev/kvm.
#
#   BIRD_DIR=DIR    holds `bird` and `birdc` 2 or 3 (default: from PATH)
#   GOBGP_DIR=DIR   holds `gobgpd` and `gobgp`; without it those checks are skipped
#   KEEPALIVED_DIR=DIR holds `keepalived`; without it the VRRP takeover is skipped
#   PROFILE=release tests the release binary, which takes minutes to build (default: debug)
#   ONLY=a,b        runs only these scenarios of bgp-lab-guest.py
#   LAB_LOGS=DIR    keeps the console and the logs of the guest's programs
set -euo pipefail
# shellcheck source=vm-lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/vm-lib.sh"
profile=${PROFILE:-debug}
bird_dir=${BIRD_DIR:-$(dirname "$(command -v bird || true)")}
[ -x "$bird_dir/bird" ] || { echo "bird is needed: set BIRD_DIR" >&2; exit 1; }

make -s -C "$l3" all
flags=()
[ "$profile" = debug ] || flags=(--profile "$profile")
cargo build --quiet --locked "${flags[@]}" --manifest-path "$l7/Cargo.toml" --bin ditchddos --example loadgen

work=$(mktemp -d)
cleanup() {
	if [ -s "$work/lab.pid" ]; then kill "$(cat "$work/lab.pid")" 2>/dev/null || true; fi
	rm -rf "$work"
}
trap cleanup EXIT

bin=$work/lab/opt/ditchddos/bin
mkdir -p "$bin"
cp -L "$l7/target/$profile/ditchddos" "$l7/target/$profile/examples/loadgen" \
	"$l3/build/ditchddos-xdp" "$l3/build/ditchddos_kern.o" "$bird_dir"/{bird,birdc} "$bin/"
[ -z "${GOBGP_DIR:-}" ] || cp -L "$GOBGP_DIR"/{gobgp,gobgpd} "$bin/"
[ -z "${KEEPALIVED_DIR:-}" ] || cp -L "$KEEPALIVED_DIR/keepalived" "$bin/"
cat >"$work/guest.sh" <<'GUEST'
# keepalived runs no check from a path that others than root own.
chown 0:0 / /opt; chown -R 0:0 /opt/ditchddos
modprobe -a veth bridge pktgen sch_tbf sch_prio cls_u32 nf_tables nft_limit
python3 -u /opt/ditchddos/test/lab.py
GUEST
stage_test_unit "$work/lab" "$work/guest.sh"
cp "$deploy/bgp-lab-guest.py" "$work/lab/opt/ditchddos/test/lab.py"
echo "ONLY=${ONLY:-}" >"$work/lab/opt/ditchddos/test/env"
build_initramfs "$work" "$work/lab" "$work/lab.zst"

VM_TIMEOUT=${VM_TIMEOUT:-900} run_guest "$work" lab "$work/lab.zst" "${CPUS:-6}" 4096 -nic none |
	grep --line-buffered -E '^(ok|FAIL|NOTE|SKIP|==|LOG|VM_RESULT)' || true
if [ -n "${LAB_LOGS:-}" ]; then
	mkdir -p "$LAB_LOGS"
	cp "$work/lab.log" "$LAB_LOGS/"
fi
grep -q '^VM_RESULT=0' "$work/lab.log"
