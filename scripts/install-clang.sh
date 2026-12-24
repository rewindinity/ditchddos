#!/bin/sh
# Installs clang 18 for the BPF object on Debian or Ubuntu, as root: from the distribution where it
# ships clang-18 (Ubuntu 24.04, Debian 13), otherwise from apt.llvm.org, whose signing key must have
# the fingerprint below. The 6.1 verifier refuses what clang 17 and older make of the object.
set -eu
CLANG_VERSION=18
LLVM_KEY_FINGERPRINT=6084F3CF814B57C1CF12EFD515CF4D18AF4F7421
export DEBIAN_FRONTEND=noninteractive

apt-get update -qq
# A name apt knows without a candidate to install is not enough.
candidate=$(apt-cache policy "clang-$CLANG_VERSION" 2>/dev/null | awk '/Candidate:/ { print $2 }')
if [ -n "$candidate" ] && [ "$candidate" != "(none)" ]; then
	apt-get install -y -qq --no-install-recommends "clang-$CLANG_VERSION" "llvm-$CLANG_VERSION" >/dev/null
else
	apt-get install -y -qq --no-install-recommends curl gnupg ca-certificates >/dev/null
	# shellcheck disable=SC1091 # the distribution's own file
	. /etc/os-release
	key=$(mktemp)
	curl -fsSL https://apt.llvm.org/llvm-snapshot.gpg.key -o "$key"
	found=$(gpg --show-keys --with-colons "$key" 2>/dev/null | awk -F: '$1 == "fpr" { print $10; exit }')
	if [ "$found" != "$LLVM_KEY_FINGERPRINT" ]; then
		echo "apt.llvm.org key has fingerprint ${found:-none}, expected $LLVM_KEY_FINGERPRINT" >&2
		exit 1
	fi
	# Only the key checked above: the file could hold others behind it.
	ring=$(mktemp -d)
	gpg --homedir "$ring" --batch --quiet --import "$key"
	gpg --homedir "$ring" --batch --export "$LLVM_KEY_FINGERPRINT" >/usr/share/keyrings/apt.llvm.org.gpg
	rm -rf "$key" "$ring"
	echo "deb [signed-by=/usr/share/keyrings/apt.llvm.org.gpg] https://apt.llvm.org/$VERSION_CODENAME/ llvm-toolchain-$VERSION_CODENAME-$CLANG_VERSION main" \
		>/etc/apt/sources.list.d/apt.llvm.org.list
	apt-get update -qq
	apt-get install -y -qq --no-install-recommends "clang-$CLANG_VERSION" "llvm-$CLANG_VERSION" >/dev/null
fi
"clang-$CLANG_VERSION" --version | head -n1
