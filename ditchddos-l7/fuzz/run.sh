#!/usr/bin/env bash
# Coverage-guided fuzzing of the parsers that read what clients, peers and feeds send, with
# libFuzzer. Runs on a stable toolchain; needs clang for libFuzzer's own C++.
#
#   fuzz/run.sh                    every target for SECS (60) seconds, JOBS (4) at a time
#   fuzz/run.sh bgp multipart      only these
#   fuzz/run.sh bgp FILE           runs one input again, such as a crash from fuzz/artifacts
#
# New inputs stay in fuzz/corpus and crashes in fuzz/artifacts, both ignored by git. Add a crash
# that was fixed to fuzz/seeds/TARGET/: `cargo test` runs the seeds.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
# What cargo-fuzz passes, without the sanitizers, which need a nightly toolchain. Unsafe code is a
# few system calls here, so overflow checks and panics are what finds bugs.
export RUSTFLAGS="--cfg fuzzing -Cpasses=sancov-module -Cllvm-args=-sanitizer-coverage-level=4 \
-Cllvm-args=-sanitizer-coverage-inline-8bit-counters -Cllvm-args=-sanitizer-coverage-pc-table \
-Cllvm-args=-sanitizer-coverage-trace-compares -Ccodegen-units=1"
triple=$(rustc -vV | sed -n 's/^host: //p')
target=${CARGO_TARGET_DIR:-../target}/fuzz
# With a target triple, build scripts and proc macros stay without the coverage flags.
CXX=${CXX:-clang++} cargo build --release --quiet --target "$triple" --target-dir "$target" ${BUILD_JOBS:+-j "$BUILD_JOBS"}
fuzz=$(realpath "$target/$triple/release/fuzz")

if [ $# = 2 ] && [ -f "$2" ]; then
	FUZZ_TARGET=$1 exec "$fuzz" "$2"
fi
[ $# -gt 0 ] || { set -- seeds/*; set -- "${@#seeds/}"; }
logs=$(mktemp -d)
trap 'rm -rf "$logs"' EXIT
one() {
	mkdir -p "corpus/$1" "artifacts/$1"
	FUZZ_TARGET=$1 "$fuzz" "corpus/$1" "seeds/$1" -max_total_time="${SECS:-60}" -timeout=5 \
		-rss_limit_mb=2048 -max_len=65536 -print_final_stats=1 \
		-artifact_prefix="artifacts/$1/" >"$logs/$1" 2>&1 && state=ok || state=FAILED
	printf '%-16s %-7s %s\n' "$1" "$state" "$(awk '/number_of_executed_units/ {runs = $2} / cov: / {for (i = 1; i < NF; i++) if ($i == "cov:") cov = $(i + 1)}
		END {print runs + 0 " runs, " cov + 0 " edges"}' "$logs/$1")"
	if [ "$state" = FAILED ]; then
		grep -vE '^#|NEW|REDUCE' "$logs/$1" | tail -n 30
		return 1
	fi
}
export -f one
export fuzz logs SECS=${SECS:-60}
printf '%s\n' "$@" | xargs -P "${JOBS:-4}" -I{} bash -c 'one {}'
