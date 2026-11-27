#!/usr/bin/env bash
# Cloud-image VMs: a real distribution with systemd and cloud-init, a virtio NIC on a QEMU user
# network that looks public (198.51.100.0/24, this host is 198.51.100.2, so nothing trusts it as
# private space), and the serial console on a unix socket that console.py drives like a provider's
# VNC console. run.sh prepares $CLOUD_WORK; the scenarios source this file.
set -u
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
WORK=${CLOUD_WORK:-$HOME/.cache/ditchddos-cloud}
IMAGES=$WORK/images
VMS=$WORK/vms
REL=$WORK/release
# Used by the scenarios that source this file.
export RELEASE_KEY=$WORK/release-key
export RESULTS=$WORK/results.txt
KEY=$WORK/id_ssh
PKG=ditchddos-v0.9.0-beta.1-linux-x86_64.tar.gz
[ -f "$REL/package-name" ] && PKG=$(cat "$REL/package-name")
TAG=${PKG#ditchddos-}
TAG=${TAG%-linux-x86_64.tar.gz}
mkdir -p "$VMS"
[ -f "$KEY" ] || ssh-keygen -q -t ed25519 -N '' -C audit -f "$KEY"

failures=0
log() { printf '[%s] %s\n' "$(date +%H:%M:%S)" "$*"; }
check() {
	local what=$1
	shift
	if "$@" >/dev/null 2>&1; then echo "ok   $what"; else
		echo "FAIL $what"
		failures=$((failures + 1))
	fi
}
fails() { ! "$@"; }

# vm_start NAME IMAGE PORTBASE [extra qemu args...]
vm_start() {
	local name=$1 image=$2 base=$3 dir="$VMS/$1"
	shift 3
	rm -rf "$dir"
	mkdir -p "$dir/seed"
	qemu-img create -q -f qcow2 -b "$IMAGES/$image" -F qcow2 "$dir/disk.qcow2" 12G
	cat >"$dir/seed/meta-data" <<EOF
instance-id: $name-$(date +%s)
local-hostname: $name
EOF
	cat >"$dir/seed/user-data" <<EOF
#cloud-config
users:
  - name: audit
    sudo: ALL=(ALL) NOPASSWD:ALL
    shell: /bin/bash
    ssh_authorized_keys: ["$(cat "$KEY.pub")"]
chpasswd:
  expire: false
  users:
    - {name: root, password: audit, type: text}
ssh_pwauth: false
EOF
	xorriso -as mkisofs -quiet -volid cidata -joliet -rock -o "$dir/seed.iso" "$dir/seed" 2>/dev/null
	echo "$base" >"$dir/portbase"
	qemu-system-x86_64 -machine q35,accel=kvm -cpu host -smp 2 -m 2048 -display none \
		-drive "if=virtio,file=$dir/disk.qcow2,format=qcow2" \
		-drive "if=virtio,file=$dir/seed.iso,format=raw,readonly=on" \
		-netdev "user,id=n0,net=198.51.100.0/24,host=198.51.100.2,dns=198.51.100.3,hostfwd=tcp:127.0.0.1:$base-:22,hostfwd=tcp:127.0.0.1:$((base + 1))-:80,hostfwd=tcp:127.0.0.1:$((base + 2))-:443,hostfwd=tcp:127.0.0.1:$((base + 3))-:8998" \
		-device virtio-net-pci,netdev=n0 \
		-chardev "socket,id=s0,path=$dir/serial.sock,server=on,wait=off,logfile=$dir/serial.log" \
		-serial chardev:s0 \
		-monitor "unix:$dir/monitor.sock,server=on,wait=off" \
		"$@" -daemonize -pidfile "$dir/qemu.pid"
}

vm_port() { echo $(($(cat "$VMS/$1/portbase") + ${2:-0})); }

ssh_opts() {
	echo "-i $KEY -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=5 -o ServerAliveInterval=5 -o ServerAliveCountMax=2 -o BatchMode=yes"
}
# vm_ssh NAME command...  (runs as root through sudo)
vm_ssh() {
	local name=$1
	shift
	# shellcheck disable=SC2046
	ssh $(ssh_opts) -p "$(vm_port "$name")" audit@127.0.0.1 "sudo bash -c $(printf '%q' "$*")"
}
vm_scp() { # NAME src... dest
	local name=$1
	shift
	# shellcheck disable=SC2046
	scp -q $(ssh_opts) -P "$(vm_port "$name")" "${@:1:$#-1}" "audit@127.0.0.1:${!#}"
}
vm_reachable() { vm_ssh "$1" true; }
vm_wait_ssh() {
	local name=$1 tries=${2:-90}
	for _ in $(seq 1 "$tries"); do
		vm_reachable "$name" 2>/dev/null && return 0
		sleep 2
	done
	return 1
}
# Through the serial console, as root, as one would from the provider's VNC console.
vm_console() { python3 "$HERE/console.py" "$VMS/$1/serial.sock" "$2" "${3:-120}"; }
vm_stop() {
	local dir="$VMS/$1"
	if [ -f "$dir/qemu.pid" ]; then
		kill "$(cat "$dir/qemu.pid")" 2>/dev/null
		for _ in $(seq 1 20); do kill -0 "$(cat "$dir/qemu.pid")" 2>/dev/null || break; sleep 0.5; done
	fi
}
vm_reboot() { vm_ssh "$1" 'systemctl reboot' 2>/dev/null; sleep 8; vm_wait_ssh "$1"; }
