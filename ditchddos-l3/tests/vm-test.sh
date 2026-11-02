#!/usr/bin/env bash
# Boots the host kernel in a throwaway KVM guest: bpf() and XDP need no sudo there, and nothing can
# touch this machine's interfaces or /sys/fs/bpf. Needs /dev/kvm and a readable kernel image.
set -euo pipefail

tests=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
l3=$(dirname "$tests")
l7=$(dirname "$l3")/ditchddos-l7
kernel=${KERNEL:-/boot/vmlinuz-linux}
modules=${MODULES:-/usr/lib/modules/$(uname -r)}

make -s -C "$l3" all build/datapath_test
cargo build --quiet --manifest-path "$l7/Cargo.toml" --bin ditchddos
test_binary=$(cargo test --manifest-path "$l7/Cargo.toml" --test xdp_pinned --no-run 2>&1 |
	grep -o 'target/debug/deps/xdp_pinned-[0-9a-f]*' | head -n 1)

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

for tool in bash ip mount ping curl sleep cat grep rm seq insmod mkdir sed env; do
	install_with_libraries "$(command -v "$tool")" "$root/usr/bin/$tool"
done
install_with_libraries "$l3/build/ditchddos-xdp" "$root/ditchddos/ditchddos-xdp"
install_with_libraries "$l3/build/datapath_test" "$root/ditchddos/datapath_test"
install_with_libraries "$l7/target/debug/ditchddos" "$root/ditchddos/ditchddos"
install_with_libraries "$l7/$test_binary" "$root/ditchddos/xdp_pinned"
cp "$l3/build/ditchddos_kern.o" "$root/ditchddos/"
cp "$tests/vm-guest.sh" "$root/ditchddos/guest.sh"
zstd -dqc "$modules/kernel/drivers/net/veth.ko.zst" >"$root/ditchddos/veth.ko"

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

timeout "${VM_TIMEOUT:-180}" qemu-system-x86_64 -enable-kvm -cpu host -smp 2 -m 2048 -no-reboot \
	-nographic -kernel "$kernel" -initrd "$work/initramfs.zst" \
	-append "console=ttyS0 quiet panic=-1 rdinit=/init" | tr -d '\r' | tee "$work/console.log"

grep -q '^VM_RESULT=0$' "$work/console.log"
