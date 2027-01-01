#!/usr/bin/env bash
set -euo pipefail

# Install whatever is missing on a Debian/Ubuntu CI runner; do nothing when
# everything is already there.
# Usage:
#   .github/scripts/ensure-deps.sh <spec>...
# where <spec> is either
#   command=package   install <package> when <command> is not on PATH
#   package           install <package> when dpkg does not list it as installed

missing=()
for spec in "$@"; do
  if [[ "${spec}" == *=* ]]; then
    command -v "${spec%%=*}" >/dev/null 2>&1 || missing+=("${spec#*=}")
  else
    status="$(dpkg-query -W -f='${Status}' "${spec}" 2>/dev/null || true)"
    [[ "${status}" == "install ok installed" ]] || missing+=("${spec}")
  fi
done

if [[ ${#missing[@]} -eq 0 ]]; then
  echo "All required tools are already installed."
  exit 0
fi

echo "Installing missing packages: ${missing[*]}"
if ! command -v apt-get >/dev/null 2>&1; then
  echo "error: apt-get not found; install these manually: ${missing[*]}" >&2
  exit 1
fi

sudo=()
if [[ "$(id -u)" -ne 0 ]]; then
  # -n: fail right away instead of hanging on a password prompt.
  sudo=(sudo -n)
fi
# Wait for the dpkg lock: several runners may share one host.
"${sudo[@]}" apt-get update
"${sudo[@]}" env DEBIAN_FRONTEND=noninteractive apt-get \
  -o DPkg::Lock::Timeout=600 install -y --no-install-recommends "${missing[@]}"

for spec in "$@"; do
  if [[ "${spec}" == *=* ]] && ! command -v "${spec%%=*}" >/dev/null 2>&1; then
    echo "error: '${spec%%=*}' is still missing after installing '${spec#*=}'" >&2
    exit 1
  fi
done
