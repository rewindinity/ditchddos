#!/usr/bin/env bash
# Downloads the newest Debian 12 (6.1) and Ubuntu 24.04 (6.8) kernels from the distributions' own
# archives and unpacks them for vm-test.sh, so that the BPF object meets the verifiers of the
# kernels most servers run. Prints one KERNEL=… MODULES=… line per kernel.
#
#   tests/fetch-kernels.sh DIR
#   eval "$(tests/fetch-kernels.sh /tmp/k | grep '^deb12')"   # then KERNEL=$KERNEL ... vm-test.sh
set -euo pipefail
dir=${1:?usage: fetch-kernels.sh DIR}
mkdir -p "$dir"
cd "$dir"

newest() { # URL REGEX
	curl -fsSL --retry 3 "$1" | grep -oE "$2" | sort -uV | tail -n1
}

unpack() { # DEB DEST
	local work
	work=$(mktemp -d)
	(cd "$work" && ar x "$1")
	tar -xf "$work"/data.tar* -C "$2"
	rm -rf "$work"
}

debian=http://deb.debian.org/debian/pool/main/l/linux-signed-amd64/
deb=$(newest "$debian" 'linux-image-6\.1\.0-[0-9]+-amd64_6\.1\.[0-9]+-[0-9]+_amd64\.deb')
# UBUNTU_MIRROR=… names another mirror, for when the main archive refuses.
ubuntu=${UBUNTU_MIRROR:-http://archive.ubuntu.com/ubuntu}/pool/main/l/linux/
image=$(newest "$ubuntu" 'linux-image-unsigned-6\.8\.0-[0-9]+-generic_6\.8\.0-[0-9]+\.[0-9]+_amd64\.deb')
modules=${image/linux-image-unsigned/linux-modules}

mkdir -p deb12/root ub24/root
[ -f "deb12/$deb" ] || curl -fsSL --retry 3 -o "deb12/$deb" "$debian$deb"
[ -f "ub24/$image" ] || curl -fsSL --retry 3 -o "ub24/$image" "$ubuntu$image"
[ -f "ub24/$modules" ] || curl -fsSL --retry 3 -o "ub24/$modules" "$ubuntu$modules"
unpack "$PWD/deb12/$deb" deb12/root
unpack "$PWD/ub24/$image" ub24/root
unpack "$PWD/ub24/$modules" ub24/root

for name in deb12 ub24; do
	kernel=$(find "$PWD/$name/root/boot" -name 'vmlinuz-*' | sort | head -n1)
	version=${kernel##*/vmlinuz-}
	echo "$name KERNEL=$kernel MODULES=$PWD/$name/root/lib/modules/$version"
done
