#!/usr/bin/env bash
# Builds a KVM guest that boots this host's kernel and systemd from the host's root, which QEMU
# exports read-only over 9p. A tmpfs overlay takes every write, so nothing reaches the host. QEMU runs
# unprivileged, so the guest reads only what this user can read.

deploy=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
l7=$(cd "$deploy/../.." && pwd)
l3=$(dirname "$l7")/ditchddos-l3
kernel=${KERNEL:-/boot/vmlinuz-linux}
modules=${MODULES:-/usr/lib/modules/$(uname -r)}

# The guests install with PROFILE=release, since the L7 Makefile would pick `lowmem` on a guest of
# 4 GiB, whose MemTotal reads a little under 4000000 kB.
build_sources() {
	make -s -C "$l3" all
	cargo build --quiet --release --locked --manifest-path "$l7/Cargo.toml" --bin ditchddos
	echo "built L7 with the release profile: $l7/target/release/ditchddos"
}

# Usage: stage_sources STAGE. The guest runs the real install targets from this copy.
stage_sources() {
	local src=$1/opt/ditchddos/src
	mkdir -p "$src/ditchddos-l3" "$src/ditchddos-l7/target/release"
	cp -a "$l3"/{Makefile,include,src,systemd,build} "$src/ditchddos-l3/"
	cp -a "$l7"/{Makefile,systemd} "$src/ditchddos-l7/"
	cp -a "$l7/target/release/ditchddos" "$src/ditchddos-l7/target/release/"
}

# Usage: stage_test_unit STAGE SCRIPT. The guest boots into a target that runs only SCRIPT.
stage_test_unit() {
	local stage=$1 script=$2
	mkdir -p "$stage/etc/systemd/system" "$stage/etc/systemd/journald.conf.d" "$stage/opt/ditchddos/test"
	cp "$script" "$stage/opt/ditchddos/test/guest.sh"
	cat >"$stage/etc/systemd/system/ditchddos-e2e.target" <<'UNIT'
[Unit]
Description=DitchDDoS test boot
Wants=ditchddos-e2e.service
UNIT
	cat >"$stage/etc/systemd/system/ditchddos-e2e.service" <<'UNIT'
[Unit]
Description=DitchDDoS test script

[Service]
Type=oneshot
Environment=HOME=/tmp PATH=/usr/local/bin:/usr/bin
EnvironmentFile=-/opt/ditchddos/test/env
ExecStart=/usr/bin/bash -c '/usr/bin/bash /opt/ditchddos/test/guest.sh; echo "VM_RESULT=$?"; echo o >/proc/sysrq-trigger'
StandardOutput=tty
StandardError=tty
TTYPath=/dev/ttyS0
UNIT
	printf '[Journal]\nStorage=volatile\nForwardToConsole=no\n' \
		>"$stage/etc/systemd/journald.conf.d/vm.conf"
}

# Usage: build_initramfs WORK STAGE OUTPUT
build_initramfs() {
	local work=$1 stage=$2 output=$3 root
	root=$(mktemp -d "$work/initramfs.XXXX")
	mkdir -p "$root"/{usr/bin,usr/lib,proc,sys,dev,run,lower,upper,newroot,modules}
	ln -s usr/bin "$root/bin"
	ln -s usr/lib "$root/lib"
	ln -s usr/lib "$root/lib64"
	local tool library path
	for tool in bash mount insmod mkdir cp cut cat rm switch_root; do
		# From the system directories: a wrapper earlier in PATH is a script the guest cannot run.
		path=$(PATH=/usr/bin:/usr/sbin:/bin:/sbin type -P "$tool")
		cp -L "$path" "$root/usr/bin/"
		ldd "$path" | grep -o '/[^ ]*' | while read -r library; do
			[ -e "$root/usr/lib/${library##*/}" ] || cp -L "$library" "$root/usr/lib/"
		done
	done
	# What 9p, overlayfs, the NIC and clsact need, dependencies first. They are loaded here because
	# the guest's root is the host's, whose /usr/lib/modules has nothing for a distro kernel booted
	# with KERNEL=. A module built into the kernel is skipped. Arch compresses with zstd, Ubuntu
	# with zstd or xz, Debian not at all (run `depmod -b` on its tree for modules.dep).
	local module wanted=() ordered=() dep
	for module in drivers/virtio/virtio_pci fs/netfs/netfs net/9p/9pnet net/9p/9pnet_virtio fs/9p/9p \
		fs/overlayfs/overlay drivers/net/virtio_net net/sched/sch_ingress net/sched/cls_bpf; do
		path=$(grep -oE "^kernel/$module\.ko(\.zst|\.xz)?" "$modules/modules.dep" || true)
		[ -n "$path" ] || continue
		for dep in $(grep -E "^$path:" "$modules/modules.dep" | cut -d: -f2 | tr ' ' '\n' | tac) "$path"; do
			wanted+=("$dep")
		done
	done
	for path in "${wanted[@]}"; do
		[[ " ${ordered[*]} " == *" $path "* ]] || ordered+=("$path")
	done
	: >"$root/modules/order"
	for path in "${ordered[@]}"; do
		local name=${path##*/}
		name=${name%.zst}
		name=${name%.xz}
		case $path in
			*.zst) zstd -dqc "$modules/$path" >"$root/modules/$name" ;;
			*.xz) xz -dc "$modules/$path" >"$root/modules/$name" ;;
			*) cp "$modules/$path" "$root/modules/$name" ;;
		esac
		echo "$name" >>"$root/modules/order"
	done
	cp -a "$stage" "$root/stage"
	cat >"$root/init" <<'INIT'
#!/usr/bin/bash
export PATH=/usr/bin
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs dev /dev
mount -t tmpfs -o mode=755 tmpfs /run
while read -r module; do insmod "/modules/$module"; done </modules/order
mount -t 9p -o ro,trans=virtio,version=9p2000.L,msize=1048576,cache=loose hostroot /lower
mount -t tmpfs -o mode=755 tmpfs /upper
mkdir -p /upper/data /upper/work
mount -t overlay overlay -o lowerdir=/lower,upperdir=/upper/data,workdir=/upper/work /newroot
cp -a /stage/. /newroot/
# The host's shadow files are unreadable here; fresh ones let systemd-sysusers add accounts.
for file in shadow gshadow; do rm -f /newroot/etc/$file; done
cut -d: -f1 /newroot/etc/passwd | while read -r name; do echo "$name:!*:20000::::::"; done >/newroot/etc/shadow
cut -d: -f1 /newroot/etc/group | while read -r name; do echo "$name:!::"; done >/newroot/etc/gshadow
exec switch_root /newroot /usr/lib/systemd/systemd
INIT
	chmod +x "$root/init"
	(cd "$root" && find . -print0 | cpio --null --quiet -o -H newc | zstd -q -T0 -3 -o "$output")
}

# Masked units would otherwise start from this host's own configuration.
GUEST_APPEND="console=ttyS0 rdinit=/init panic=-1 quiet loglevel=3 fstab=no luks=no \
systemd.gpt_auto=no \
systemd.unit=ditchddos-e2e.target systemd.show_status=error \
systemd.mask=NetworkManager.service systemd.mask=NetworkManager-wait-online.service \
systemd.mask=systemd-networkd-wait-online.service systemd.mask=systemd-timesyncd.service \
systemd.mask=systemd-random-seed.service"

# Usage: run_guest WORK NAME INITRAMFS CPUS MEMORY [QEMU ARGS...]. The console goes to WORK/NAME.log.
run_guest() {
	local work=$1 name=$2 initramfs=$3 cpus=$4 memory=$5
	shift 5
	timeout "${VM_TIMEOUT:-600}" qemu-system-x86_64 -enable-kvm -cpu host -smp "$cpus" -m "$memory" \
		-no-reboot -nographic -pidfile "$work/$name.pid" \
		-kernel "$kernel" -initrd "$initramfs" -append "$GUEST_APPEND" \
		-virtfs local,path=/,mount_tag=hostroot,security_model=none,readonly=on,multidevs=remap \
		"$@" </dev/null | stdbuf -oL tr -d '\r' | tee "$work/$name.log"
}
