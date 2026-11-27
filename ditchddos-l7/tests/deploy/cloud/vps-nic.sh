#!/usr/bin/env bash
# Runs inside a privileged container (run.sh vps-nic starts it, with $CLOUD_WORK at /cloud): a
# VPS-like virtio NIC (tap + vhost-net, so the host's GRO and checksum offloads reach the guest), a
# Debian 12 cloud guest, install.sh, the XDP attach mode, a ban on the real data path and a short SYN
# flood. The container's own network namespace keeps the bridge, tap and NAT off this host.
#   vps-nic.sh on|off   (ctrl_guest_offloads: off is a host the guest cannot turn offloads off on)
set -u
CTRL=$1
PKG=$(cat /cloud/release/package-name)
W=/work
mkdir -p "$W" && cd "$W" || exit 1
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
export DEBIAN_FRONTEND=noninteractive
if ! command -v qemu-system-x86_64 >/dev/null; then
	if ! { apt-get update -qq >/dev/null && apt-get install -y -qq --no-install-recommends qemu-system-x86 \
		qemu-utils iproute2 dnsmasq-base openssh-client xorriso iptables curl python3 hping3 procps >/dev/null 2>&1; }; then
		echo "FAIL apt"
		exit 1
	fi
fi

ip link add br0 type bridge
ip addr add 198.51.100.1/24 dev br0
ip link set br0 up
ip tuntap add dev tap0 mode tap vnet_hdr
ip link set tap0 master br0 up
sysctl -qw net.ipv4.ip_forward=1
iptables -t nat -A POSTROUTING -s 198.51.100.0/24 ! -o br0 -j MASQUERADE
dnsmasq --interface=br0 --bind-interfaces --dhcp-range=198.51.100.50,198.51.100.60,12h \
	--dhcp-host=52:54:00:aa:00:01,198.51.100.15 --server=1.1.1.1 --no-resolv --pid-file=$W/dnsmasq.pid

KEY=/cloud/id_ssh
cp "$KEY" $W/key && chmod 600 $W/key
mkdir -p $W/seed
cat >$W/seed/meta-data <<EOF
instance-id: tap-$CTRL
local-hostname: tap-$CTRL
EOF
cat >$W/seed/user-data <<EOF
#cloud-config
users:
  - name: audit
    sudo: ALL=(ALL) NOPASSWD:ALL
    shell: /bin/bash
    ssh_authorized_keys: ["$(cat "$KEY.pub")"]
EOF
xorriso -as mkisofs -quiet -volid cidata -joliet -rock -o $W/seed.iso $W/seed 2>/dev/null
qemu-img create -q -f qcow2 -b /cloud/images/debian-12.qcow2 -F qcow2 $W/disk.qcow2 12G
qemu-system-x86_64 -machine q35,accel=kvm -cpu host -smp 2 -m 2048 -display none \
	-drive if=virtio,file=$W/disk.qcow2,format=qcow2 -drive if=virtio,file=$W/seed.iso,format=raw,readonly=on \
	-netdev tap,id=n0,ifname=tap0,script=no,downscript=no,vhost=on \
	-device "virtio-net-pci,netdev=n0,mac=52:54:00:aa:00:01,ctrl_guest_offloads=$CTRL" \
	-serial file:$W/serial.log -daemonize -pidfile $W/qemu.pid

S="ssh -i $W/key -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=5 -o BatchMode=yes audit@198.51.100.15"
g() { $S "sudo bash -c $(printf '%q' "$*")"; }
up=0
for _ in $(seq 1 90); do g true 2>/dev/null && { up=1; break; }; sleep 2; done
check "guest boots on a tap + vhost-net NIC (ctrl_guest_offloads=$CTRL)" test $up = 1
[ $up = 1 ] || exit 1
IF=$(g "ip -o route get 1.1.1.1 | sed -n 's/.* dev \([^ ]*\).*/\1/p'")
log "guest interface $IF, kernel $(g 'uname -r')"
log "offloads before attach:"
g "ethtool -k $IF | grep -E 'generic-receive|large-receive|rx-gro-hw|rx-checksum|tcp-segmentation'" | sed 's/^/     /'

scp -q -i $W/key -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR \
	"/cloud/release/$PKG" /cloud/release/SHA256SUMS /cloud/release/SHA256SUMS.sig /cloud/release/install.sh audit@198.51.100.15:
g "bash /home/audit/install.sh install --yes --interface $IF --package /home/audit/$PKG" >$W/install.log 2>&1
check "install.sh attaches on the VPS-like NIC" test $? = 0
grep -iE "refused native|attached|warning" $W/install.log | sed 's/^/     /'
g "journalctl -u ditchddos-xdp@$IF --no-pager -o cat" | grep -iE "attached|refused|generic|tcx|clsact" | sed 's/^/     /'
mode=$(g "ditchddos-xdp status" | grep -oE "${IF}[^a-z]*\(?(native|generic|offload)" | grep -oE 'native|generic|offload' | head -1)
log "attach mode: ${mode:-unknown}"
echo "MODE=$mode" >$W/result
log "offloads after attach:"
g "ethtool -k $IF | grep -E 'generic-receive|large-receive|rx-gro-hw|rx-checksum'" | sed 's/^/     /'
check "SSH over the filtered NIC still works" g true
check "ping passes" ping -c 2 -W 1 198.51.100.15

g "nohup ditchddos-xdp ban 198.51.100.1 12 manual >/dev/null 2>&1 &"
sleep 2
check "a ban drops the client on the real data path" bash -c '! ping -c 2 -W 1 198.51.100.15'
sleep 14
check "the ban expires and the client is back" ping -c 3 -W 1 198.51.100.15

flood() { # label
	g "ditchddos-xdp status" >"$W/st-before-$1" 2>&1
	g "cat /proc/stat | head -1" >"$W/cpu-before-$1"
	timeout 10 hping3 -S -p 22 --flood --rand-source -q 198.51.100.15 >/dev/null 2>&1
	g "cat /proc/stat | head -1" >"$W/cpu-after-$1"
	g "ditchddos-xdp status" >"$W/st-after-$1" 2>&1
	python3 - "$W/cpu-before-$1" "$W/cpu-after-$1" "$1" <<'PY'
import sys
a=list(map(int,open(sys.argv[1]).read().split()[1:]));b=list(map(int,open(sys.argv[2]).read().split()[1:]))
d=[y-x for x,y in zip(a,b)];tot=sum(d) or 1
print(f"     {sys.argv[3]}: guest CPU busy {100*(tot-d[3]-d[4])/tot:.0f}% (softirq {100*d[6]/tot:.0f}%) during a 10 s spoofed SYN flood to port 22")
PY
	check "SSH survives the $1 flood" g true
}
flood "$mode"
grep -iE "drop|pass" $W/st-after-"$mode" | head -8 | sed 's/^/     /'

echo "failures: $failures"
kill "$(cat $W/qemu.pid)" 2>/dev/null
[ "$failures" -eq 0 ]
