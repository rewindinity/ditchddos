#!/usr/bin/env bash
# Boots the host kernel in a throwaway KVM guest: bpf() and XDP need no sudo there, and nothing can
# touch this machine's interfaces or /sys/fs/bpf. Needs /dev/kvm and a readable kernel image.
# VM_ONLY=name,... runs only those scenarios of vm-guest.sh (scenario_ left out). OBJECT=path tests
# that BPF object instead of the one this checkout builds. FUZZ_FRAMES and FUZZ_SEED send more, or
# other, random packets in the datapath scenario.
set -euo pipefail

tests=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
l3=$(dirname "$tests")
l7=$(dirname "$l3")/ditchddos-l7
kernel=${KERNEL:-/boot/vmlinuz-linux}
modules=${MODULES:-/usr/lib/modules/$(uname -r)}

make -s -C "$l3" all build/datapath_test build/synproxy_peer build/xdp_pass.o
target=${CARGO_TARGET_DIR:-$l7/target}
cargo build --quiet --manifest-path "$l7/Cargo.toml" --bin ditchddos
test_binary() {
	cargo test --manifest-path "$l7/Cargo.toml" --test "$1" --no-run 2>&1 |
		grep -o "debug/[^ )]*/$1-[0-9a-f]*" | head -n 1
}
pinned_test=$(test_binary xdp_pinned)
quic_test=$(test_binary quic_xdp)

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
root=$work/root
mkdir -p "$root"/{usr/bin,usr/lib,proc,sys,dev,tmp,run,var,ditchddos}
ln -s usr/bin "$root/bin"
ln -s usr/lib "$root/lib"
ln -s usr/lib "$root/lib64"
ln -s ../run "$root/var/run"

install_with_libraries() {
	cp -L "$1" "$2"
	ldd "$1" | grep -o '/[^ ]*' | while read -r library; do
		[ -e "$root/usr/lib/${library##*/}" ] || cp -L "$library" "$root/usr/lib/"
	done
}

for tool in bash ip mount ping curl sleep cat grep rm seq insmod mkdir sed env sysctl tc ls cp head tail stat chmod \
	setpriv nsenter ln sh awk sort basename date id mv timeout tr readlink cut; do
	# From the system directories: a wrapper earlier in PATH is a script that the guest cannot run.
	install_with_libraries "$(PATH=/usr/bin:/usr/sbin:/bin:/sbin type -P "$tool")" "$root/usr/bin/$tool"
done
install_with_libraries "$l3/build/ditchddos-xdp" "$root/ditchddos/ditchddos-xdp"
install_with_libraries "$l3/build/datapath_test" "$root/ditchddos/datapath_test"
install_with_libraries "$target/debug/ditchddos" "$root/ditchddos/ditchddos"
install_with_libraries "$target/$pinned_test" "$root/ditchddos/xdp_pinned"
install_with_libraries "$target/$quic_test" "$root/ditchddos/quic_xdp"
install_with_libraries "$l3/build/synproxy_peer" "$root/ditchddos/synproxy_peer"
cp "$l3/build/xdp_pass.o" "$root/ditchddos/"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 7 -subj /CN=e2e.test \
	-addext subjectAltName=DNS:e2e.test -keyout "$root/ditchddos/e2e.key" \
	-out "$root/ditchddos/e2e.crt" 2>/dev/null
# OBJECT= tests a BPF object built elsewhere, such as the one a release package carries, since
# the verifier of an older kernel can refuse what another clang made of the same source.
cp "${OBJECT:-$l3/build/ditchddos_kern.o}" "$root/ditchddos/ditchddos_kern.o"
if [ -n "${PREVIOUS_L3:-}" ]; then
	mkdir -p "$root/ditchddos/previous"
	install_with_libraries "$PREVIOUS_L3/build/ditchddos-xdp" "$root/ditchddos/previous/ditchddos-xdp"
	cp "$PREVIOUS_L3/build/ditchddos_kern.o" "$root/ditchddos/previous/"
fi
cp "$tests/vm-guest.sh" "$root/ditchddos/guest.sh"
cp "$(dirname "$l3")/scripts/ditchddos-emergency" "$root/ditchddos/"
for module in drivers/net/veth net/sched/sch_ingress net/sched/cls_bpf; do
	source=$modules/kernel/$module.ko
	if [ -e "$source.zst" ]; then
		zstd -dqc "$source.zst" >"$root/ditchddos/${module##*/}.ko"
	elif [ -e "$source.xz" ]; then
		xz -dc "$source.xz" >"$root/ditchddos/${module##*/}.ko"
	else
		cp "$source" "$root/ditchddos/${module##*/}.ko"
	fi
done
# Optional, for scenario_virtio: whichever of these a kernel builds as modules rather than in.
for module in drivers/virtio/virtio drivers/virtio/virtio_ring drivers/virtio/virtio_pci_legacy_dev \
	drivers/virtio/virtio_pci_modern_dev drivers/virtio/virtio_pci net/core/failover \
	drivers/net/net_failover drivers/net/virtio_net; do
	source=$modules/kernel/$module.ko
	if [ -e "$source.zst" ]; then
		zstd -dqc "$source.zst" >"$root/ditchddos/${module##*/}.ko"
	elif [ -e "$source.xz" ]; then
		xz -dc "$source.xz" >"$root/ditchddos/${module##*/}.ko"
	elif [ -e "$source" ]; then
		cp "$source" "$root/ditchddos/${module##*/}.ko"
	fi
done

cat >"$root/init" <<'INIT'
#!/usr/bin/bash
export PATH=/usr/bin
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs dev /dev
mount -t tmpfs tmpfs /tmp
mount -t tmpfs tmpfs /run
mount -t bpf bpf /sys/fs/bpf
ip link set lo up
bash /ditchddos/guest.sh
echo "VM_RESULT=$?"
echo o >/proc/sysrq-trigger
sleep 10
INIT
chmod +x "$root/init"

(cd "$root" && find . -print0 | cpio --null --quiet -o -H newc | zstd -q -T0 -3 -o "$work/initramfs.zst")

timeout "${VM_TIMEOUT:-600}" qemu-system-x86_64 -enable-kvm -cpu host -smp "${VM_SMP:-2}" -m "${VM_MEM:-4096}" -no-reboot \
	-nographic -kernel "$kernel" -initrd "$work/initramfs.zst" \
	-netdev user,id=n0,restrict=on -device virtio-net-pci,netdev=n0 \
	-netdev user,id=n1,restrict=on -device virtio-net-pci,netdev=n1,ctrl_guest_offloads=off \
	-append "console=ttyS0 quiet panic=-1 rdinit=/init ditchddos.only=${VM_ONLY:-all} DATAPATH_FUZZ_FRAMES=${FUZZ_FRAMES:-100000} DATAPATH_FUZZ_SEED=${FUZZ_SEED:-0}" | tr -d '\r' | tee "$work/console.log"

grep -q '^VM_RESULT=0$' "$work/console.log"
