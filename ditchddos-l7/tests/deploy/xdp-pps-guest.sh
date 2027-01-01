#!/usr/bin/bash
# XDP packet rate without the inter-guest link: kernel pktgen in a namespace sends over a
# four-queue veth into the filter. One RESULT line per scenario.
set -u
SRC=/opt/ditchddos/src
modprobe veth
modprobe pktgen
make -s -C "$SRC/ditchddos-l3" install >/dev/null

ip netns add gen
ip link add vx numtxqueues 4 numrxqueues 4 type veth peer name vy numtxqueues 4 numrxqueues 4 netns gen
ip addr add 10.9.0.1/24 dev vx
ip link set vx up
ip -n gen addr add 10.9.0.2/24 dev vy
ip -n gen link set vy up
ethtool -K vx gro on >/dev/null 2>&1
dst_mac=$(cat /sys/class/net/vx/address)
ditchddos-xdp attach -B vx >/dev/null || { echo "RESULT attach failed"; exit 1; }
ditchddos-xdp status | grep -E '^attached|^presets|^preset' | sed 's/^/STATUS /'

cpus=$(nproc)
pg() { echo "$2" | ip netns exec gen tee "/proc/net/pktgen/$1" >/dev/null; }
setup_pktgen() { # SIZE SRC_MIN SRC_MAX UDP_SRC
	local thread
	for thread in $(seq 0 $((cpus - 1))); do
		pg "kpktgend_$thread" rem_device_all
		pg "kpktgend_$thread" "add_device vy@$thread"
		local dev="vy@$thread"
		pg "$dev" "count 0"
		pg "$dev" "clone_skb 0"
		pg "$dev" "pkt_size $1"
		pg "$dev" "dst 10.9.0.1"
		pg "$dev" "dst_mac $dst_mac"
		pg "$dev" "src_min $2"
		pg "$dev" "src_max $3"
		pg "$dev" "flag IPSRC_RND"
		pg "$dev" "udp_src_min $4"
		pg "$dev" "udp_src_max $4"
		pg "$dev" "udp_dst_min 9"
		pg "$dev" "udp_dst_max 9"
		pg "$dev" "queue_map_min $thread"
		pg "$dev" "queue_map_max $thread"
		pg "$dev" "burst 32"
	done
}
drops() { ditchddos-xdp status | awk '/^packets drop_/ { d += $3 } END { print d + 0 }'; }
run() { # NAME SIZE SRC_MIN SRC_MAX UDP_SRC
	setup_pktgen "$2" "$3" "$4" "$5"
	local rx0 d0 rx1 d1 t0 t1
	(echo start | ip netns exec gen tee /proc/net/pktgen/pgctrl >/dev/null) &
	local runner=$!
	sleep 3
	rx0=$(cat /sys/class/net/vx/statistics/rx_packets) d0=$(drops) t0=$(date +%s.%N)
	read -r _ u0 n0 s0 i0 w0 q0 sq0 _ </proc/stat
	sleep "${SECONDS_PER_RUN:-10}"
	rx1=$(cat /sys/class/net/vx/statistics/rx_packets) d1=$(drops) t1=$(date +%s.%N)
	read -r _ u1 n1 s1 i1 w1 q1 sq1 _ </proc/stat
	echo stop | ip netns exec gen tee /proc/net/pktgen/pgctrl >/dev/null
	wait "$runner" 2>/dev/null
	local sent
	sent=$(ip netns exec gen cat /sys/class/net/vy/statistics/tx_packets)
	python3 - "$1" "$rx0" "$rx1" "$d0" "$d1" "$t0" "$t1" "$sent" "$((sq1 - sq0))" \
		"$((u1 + n1 + s1 + q1 + sq1 - u0 - n0 - s0 - q0 - sq0))" "$((i1 + w1 - i0 - w0))" <<'PY'
import sys
name, rx0, rx1, d0, d1, t0, t1, sent, softirq, busy, idle = sys.argv[1:]
dt = float(t1) - float(t0)
print(f"RESULT {name} rx_pps={(int(rx1) - int(rx0)) / dt:,.0f} xdp_drop_pps={(int(d1) - int(d0)) / dt:,.0f} "
      f"softirq={int(softirq) / (int(busy) + int(idle)) * 100:.0f}% busy={int(busy) / (int(busy) + int(idle)) * 100:.0f}%")
PY
}

count_destinations() { # on|off: what L7 sets for defense.carpet
	python3 - "$1" <<'PY'
import ctypes, struct, sys
libc = ctypes.CDLL(None, use_errno=True)
def bpf(command, attr):
    result = libc.syscall(321, command, ctypes.create_string_buffer(attr, 128), 128)
    if result < 0:
        raise OSError(ctypes.get_errno(), f"bpf({command})")
    return result
path = ctypes.create_string_buffer(b"/sys/fs/bpf/ditchddos/xdp_stage_config")
fd = bpf(7, struct.pack("QII", ctypes.addressof(path), 0, 0))
key, value = ctypes.create_string_buffer(4), ctypes.create_string_buffer(256)
entry = struct.pack("IxxxxQQQ", fd, ctypes.addressof(key), ctypes.addressof(value), 0)
bpf(1, entry)
flags = struct.unpack_from("I", value)[0]
struct.pack_into("I", value, 0, flags | 0x40 if sys.argv[1] == "on" else flags & ~0x40)
bpf(2, entry)
PY
}
echo "NOTE cpus=$cpus kernel=$(uname -r)"
run pass-random-sources 64 1.0.0.1 126.255.255.254 40000
count_destinations on
run pass-counting-destinations 64 1.0.0.1 126.255.255.254 40000
count_destinations off
run pass-random-sources-again 64 1.0.0.1 126.255.255.254 40000
ditchddos-xdp cidr add manual 0.0.0.0/1 >/dev/null
run manual-prefix-drop 64 1.0.0.1 126.255.255.254 40000
count_destinations on
run manual-prefix-drop-counting 64 1.0.0.1 126.255.255.254 40000
count_destinations off
ditchddos-xdp cidr del 0.0.0.0/1 >/dev/null
run amp-source-53 64 1.0.0.1 126.255.255.254 53
run single-source 64 203.0.113.9 203.0.113.9 40000
ditchddos-xdp unban 203.0.113.9 >/dev/null 2>&1
python3 -c '
import random
random.seed(3)
with open("/tmp/big.txt", "w") as out:
    for _ in range(1_000_000):
        out.write(f"{random.randint(128, 223)}.{random.randint(0, 255)}.{random.randint(0, 255)}.{random.randint(1, 254)}\n")
'
ditchddos-xdp preset malicious on >/dev/null
started=$(date +%s.%N)
ditchddos-xdp cidr load malicious 1 /tmp/big.txt >/dev/null 2>&1 || echo "NOTE cidr load failed"
echo "NOTE loaded 1M addresses in $(python3 -c "import time; print(round(time.time() - $started, 1))") s"
run pass-with-1M-set 64 1.0.0.1 126.255.255.254 40000
ditchddos-xdp status | grep -E '^packets' | sed 's/^/STATUS /'
echo "XDP-PPS done"
