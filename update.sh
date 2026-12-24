#!/usr/bin/env bash
# Updates DitchDDoS to the latest release (or to --version vX.Y.Z).
#
# Uses install.sh from the same directory when it is there and nobody else could have put it there,
# as in a directory like /tmp. Otherwise it downloads install.sh
# from the latest release, checks it against that release's SHA256SUMS and runs it.
#
#   sudo ./update.sh [--version vX.Y.Z] [--yes]   (any option of install.sh update)
set -euo pipefail

REPO="rewindinity/ditchddos"

here=""
if [ -n "${BASH_SOURCE[0]:-}" ] && [ -f "${BASH_SOURCE[0]}" ]; then
	here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)
fi

# Whether only root and whoever runs this script can write PATH. The group may, where it is the
# owner's own, as a checkout under umask 002 has it.
only_ours() {
	local uid gid mode
	read -r uid gid mode < <(stat -c '%u %g %a' -- "$1") || return 1
	[ "$uid" = 0 ] || [ "$uid" = "$(id -u)" ] || [ "$uid" = "${SUDO_UID:-0}" ] || return 1
	((8#$mode & 2)) && return 1
	! ((8#$mode & 16)) || [ "$gid" = "$uid" ]
}

if [ -n "$here" ] && [ -f "$here/install.sh" ]; then
	if only_ours "$here" && only_ours "$here/install.sh"; then
		exec bash "$here/install.sh" update "$@"
	fi
	echo "warning: others can write to $here, so its install.sh is not used; downloading it" >&2
fi

command -v curl >/dev/null 2>&1 || {
	echo "error: curl is required" >&2
	exit 1
}
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
base="https://github.com/$REPO/releases/latest/download"
curl -fsSL --proto '=https' -o "$work/install.sh" "$base/install.sh"
curl -fsSL --proto '=https' -o "$work/SHA256SUMS" "$base/SHA256SUMS"
want=$(awk '$2 == "install.sh" { print $1 }' "$work/SHA256SUMS")
if command -v sha256sum >/dev/null 2>&1; then
	got=$(sha256sum "$work/install.sh" | cut -d' ' -f1)
else
	got=$(shasum -a 256 "$work/install.sh" | cut -d' ' -f1)
fi
if [ -z "$want" ] || [ "$want" != "$got" ]; then
	echo "error: install.sh does not match the release's SHA256SUMS" >&2
	exit 1
fi
bash "$work/install.sh" update "$@"
