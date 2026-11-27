#!/usr/bin/env bash
# Production checks on real distributions under KVM: the cloud images of Debian 12 and 13 and Ubuntu
# 22.04 and 24.04 with systemd and cloud-init, the release package built as CI builds it, signed with
# a throwaway key, and install.sh driving it. Nothing touches this host's network: guests sit on QEMU
# user networks, and the VPS-like NIC test runs QEMU inside a privileged container's own namespace.
#
#   run.sh all                          prepare, every scenario, a summary (about 25 minutes)
#   run.sh prepare                      images, package, key, browsers
#   run.sh full|matrix|browser NAME IMAGE PORTBASE
#   run.sh upgrade NAME IMAGE PORTBASE  needs OLD_PACKAGE or OLD_REF
#   run.sh vps-nic on|off               tap + vhost-net NIC in a privileged docker container
#
# CLOUD_WORK   where images, guests and logs go (default ~/.cache/ditchddos-cloud, a few GB)
# PACKAGE      a built ditchddos-<tag>-<distro>-x86_64.tar.gz; without it, make package-container
#              DISTRO=ubuntu:22.04 builds one from this checkout
# OLD_PACKAGE  the package of a release to update from; OLD_REF builds it from a git ref instead
#
# Needs /dev/kvm, qemu-system-x86_64, qemu-img, xorriso, ssh, python3, curl; docker for the package
# build and vps-nic; node and npm for the browser scenario. No root.
set -euo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
repo=$(cd "$here/../../../.." && pwd)
WORK=${CLOUD_WORK:-$HOME/.cache/ditchddos-cloud}
export CLOUD_WORK=$WORK
mkdir -p "$WORK/images" "$WORK/release" "$WORK/logs"
[ -f "$WORK/id_ssh" ] || ssh-keygen -q -t ed25519 -N '' -C ditchddos-cloud -f "$WORK/id_ssh"

say() { printf '[%s] %s\n' "$(date +%H:%M:%S)" "$*"; }

image() { # NAME URL SUMS-URL HASH-TOOL
	local file="$WORK/images/$1" sums
	[ -s "$file.ok" ] && return 0
	say "downloading $1"
	curl -fsSL --retry 3 -o "$file" "$2"
	sums=$(curl -fsSL --retry 3 "$3")
	grep -q "$(${4} "$file" | cut -d' ' -f1)" <<<"$sums" || { echo "$1 does not match $3" >&2; exit 1; }
	echo ok >"$file.ok"
}

prepare_images() {
	image debian-12.qcow2 https://cloud.debian.org/images/cloud/bookworm/latest/debian-12-genericcloud-amd64.qcow2 \
		https://cloud.debian.org/images/cloud/bookworm/latest/SHA512SUMS sha512sum
	image debian-13.qcow2 https://cloud.debian.org/images/cloud/trixie/latest/debian-13-genericcloud-amd64.qcow2 \
		https://cloud.debian.org/images/cloud/trixie/latest/SHA512SUMS sha512sum
	image ubuntu-22.04.img https://cloud-images.ubuntu.com/jammy/current/jammy-server-cloudimg-amd64.img \
		https://cloud-images.ubuntu.com/jammy/current/SHA256SUMS sha256sum
	image ubuntu-24.04.img https://cloud-images.ubuntu.com/noble/current/noble-server-cloudimg-amd64.img \
		https://cloud-images.ubuntu.com/noble/current/SHA256SUMS sha256sum
}

build_package() { # DIR VERSION -> prints the package path
	make -s -C "$1" package-container DISTRO=ubuntu:22.04 VERSION="$2" PKGDIR=.cloud-packages >&2
	echo "$1/.cloud-packages/ditchddos-$2-ubuntu-22.04-x86_64.tar.gz"
}

prepare_release() {
	local package=${PACKAGE:-} tag rel=$WORK/release
	if [ -z "$package" ]; then
		tag=v$(sed -n 's/^version = "\(.*\)"/\1/p' "$repo/ditchddos-l7/Cargo.toml" | head -n1)
		say "building the $tag package as release.yml does (ubuntu:22.04, clang 18)"
		package=$(build_package "$repo" "$tag")
	fi
	tag=$(tar -xzOf "$package" --wildcards '*/VERSION')
	cp "$package" "$rel/ditchddos-$tag-linux-x86_64.tar.gz"
	echo "ditchddos-$tag-linux-x86_64.tar.gz" >"$rel/package-name"
	[ -f "$WORK/release-key" ] || ssh-keygen -q -t ed25519 -N '' -C ditchddos-cloud-release -f "$WORK/release-key"
	sed "s|^RELEASE_SIGNERS=\".*\"|RELEASE_SIGNERS=\"$(cut -d' ' -f1,2 "$WORK/release-key.pub")\"|" \
		"$repo/install.sh" >"$rel/install.sh"
	(cd "$rel" && sha256sum "ditchddos-$tag-linux-x86_64.tar.gz" >SHA256SUMS && rm -f SHA256SUMS.sig &&
		ssh-keygen -q -Y sign -n ditchddos-release -f "$WORK/release-key" SHA256SUMS)
	rm -rf "$WORK/release-bad"
	say "release $tag ready in $rel"
}

prepare_old() {
	if [ -z "${OLD_PACKAGE:-}" ] && [ -n "${OLD_REF:-}" ]; then
		rm -rf "$WORK/old-src" && mkdir -p "$WORK/old-src"
		git -C "$repo" archive "$OLD_REF" | tar -x -C "$WORK/old-src"
		say "building the package of $OLD_REF"
		OLD_PACKAGE=$(build_package "$WORK/old-src" "$OLD_REF")
	fi
	if [ -n "${OLD_PACKAGE:-}" ]; then export OLD_PACKAGE; fi
}

prepare_browser() {
	command -v npm >/dev/null || return 0
	mkdir -p "$WORK/browser"
	if [ ! -d "$WORK/browser/node_modules/playwright" ]; then
		(cd "$WORK/browser" && npm init -y >/dev/null && npm i --silent playwright@1.56.1)
	fi
	(cd "$WORK/browser" && PLAYWRIGHT_BROWSERS_PATH="$WORK/browser/pw" npx playwright install chromium firefox >/dev/null)
}

vps_nic() {
	docker image inspect ditchddos-cloud-qemu >/dev/null 2>&1 || printf '%s\n' 'FROM ubuntu:24.04' \
		'RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends qemu-system-x86 qemu-utils iproute2 dnsmasq-base openssh-client xorriso iptables curl python3 hping3 procps iputils-ping >/dev/null' |
		docker build -q -t ditchddos-cloud-qemu - >/dev/null
	# The image by its resolved path, since a symlink in $WORK points outside the mounted directory.
	docker run --rm --name "ditchddos-cloud-nic-$1" --privileged -v "$WORK:/cloud:ro" -v "$here:/scripts:ro" \
		-v "$(readlink -f "$WORK/images/debian-12.qcow2"):/cloud/images/debian-12.qcow2:ro" \
		ditchddos-cloud-qemu bash /scripts/vps-nic.sh "$1"
}

scenario() { # LOG SCRIPT ARGS...
	local log=$WORK/logs/$1.log
	shift
	set +e
	"$@" >"$log" 2>&1
	echo "exit $?" >>"$log"
	set -e
}

case "${1:-all}" in
prepare)
	prepare_images
	prepare_release
	prepare_browser
	;;
full | matrix | browser | upgrade)
	[ "$1" = upgrade ] && prepare_old
	exec bash "$here/$1.sh" "${@:2}"
	;;
vps-nic) vps_nic "${2:?on or off}" ;;
all)
	prepare_images
	prepare_release
	prepare_browser
	prepare_old
	: >"$WORK/results.txt"
	say "running the scenarios (five guests at once, 2 GB each)"
	scenario full-deb12 bash "$here/full.sh" deb12 debian-12.qcow2 22210 &
	scenario full-ub24 bash "$here/full.sh" ub24 ubuntu-24.04.img 22220 &
	scenario matrix-deb13 bash "$here/matrix.sh" deb13 debian-13.qcow2 22250 &
	scenario matrix-ub22 bash "$here/matrix.sh" ub22 ubuntu-22.04.img 22260 &
	if [ -n "${OLD_PACKAGE:-}" ]; then
		scenario upgrade-ub24 bash "$here/upgrade.sh" upg24 ubuntu-24.04.img 22230 &
	fi
	wait
	command -v node >/dev/null && scenario browser-deb13 bash "$here/browser.sh" web13 debian-13.qcow2 22270
	if command -v docker >/dev/null; then
		scenario vps-nic-on vps_nic on
		scenario vps-nic-off vps_nic off
	fi
	say "summary (logs in $WORK/logs, guests' files in $WORK/vms)"
	for log in "$WORK"/logs/*.log; do
		printf '  %-16s %3d ok %3d failed\n' "$(basename "$log" .log)" "$(grep -c '^ok' "$log")" "$(grep -c '^FAIL' "$log")"
		grep '^FAIL' "$log" | sed 's/^/      /'
	done
	cat "$WORK/results.txt"
	! grep -q '^FAIL' "$WORK"/logs/*.log
	;;
*)
	sed -n '2,20p' "$0"
	exit 2
	;;
esac
