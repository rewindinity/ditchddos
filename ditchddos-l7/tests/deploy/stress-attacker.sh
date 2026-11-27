#!/usr/bin/bash
# Attacking side of stress-test.sh. Floods come from 198.18.0.0/15, routed locally so
# that any address in it can be bound; probes of legitimate traffic come from 192.0.2.50.
set -u

BIN=/opt/ditchddos/bin
TARGET=192.0.2.1
C=${SECONDS_PER_PHASE:-25}
SOAK=${SOAK_SECONDS:-300}

nic=$(for dev in /sys/class/net/*; do [ -e "$dev/device" ] && basename "$dev"; done | head -n 1)
ip addr add 192.0.2.2/24 dev "$nic"
ip addr add 192.0.2.50/32 dev "$nic"
ip addr add 192.0.2.51/32 dev "$nic"
ip addr add 192.0.2.52/32 dev "$nic"
ip link set "$nic" up
ip link set lo up
ip route add local 198.18.0.0/15 dev lo
ip route add "$TARGET/32" dev "$nic" src 192.0.2.50
sysctl -qw net.ipv4.ip_local_port_range="1024 65535" net.ipv4.tcp_tw_reuse=1
ulimit -n 1048576

# Notifications from the target arrive here as ntfy posts.
cat >/tmp/notify.py <<'PY'
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode(errors="replace")
        title = self.headers.get("Title", "")
        print(f"NOTIFY t={time.time():.1f} title={title!r} body={body[:300]!r}", flush=True)
        self.send_response(200)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"{}")
    do_PUT = do_POST
HTTPServer(("192.0.2.2", 8001), Handler).serve_forever()
PY
# Started from a subshell, so that it is no job of this shell and the phases' `wait` returns.
(python3 -u /tmp/notify.py >/dev/ttyS0 2>&1 &)

for _ in $(seq 1 600); do
	curl -s -o /dev/null --max-time 1 -H 'Host: bench.test' "http://$TARGET/" && break
	sleep 0.5
done
sleep 5

now() { date +%s.%N; }
control() { curl -s --max-time 120 "http://$TARGET:7999/$1"; }
START_AT=${START_AT:-}
phase() {
	local name=$1
	shift
	if [ -n "$START_AT" ]; then
		[ "$name" = "$START_AT" ] || return 0
		START_AT=
	fi
	control reset >/dev/null
	echo "PHASE $name start $(now) bans=$(control bans)"
	"$@"
	echo "PHASE $name end $(now) bans=$(control bans)"
	sleep 5
}
# The same legitimate visitor over HTTP/1.1, HTTPS and HTTP/3, five requests a second each.
probes() {
	local name=$1 seconds=${2:-$C}
	timeout -k 5 $((seconds + 30)) "$BIN/loadgen" --mode http --target "$TARGET:80" --host probe.test \
		--connections 1 --fresh --interval-ms 200 --duration "$seconds" --sources 192.0.2.50/32 |
		sed "s/^/PROBE $name http /" &
	timeout -k 5 $((seconds + 30)) "$BIN/loadgen" --mode https --target "$TARGET:443" --host probe.test \
		--connections 1 --fresh --interval-ms 200 --duration "$seconds" --sources 192.0.2.51/32 |
		sed "s/^/PROBE $name https /" &
	timeout -k 5 $((seconds + 30)) "$BIN/stresskit" --mode h3-requests --target "$TARGET:443" --host probe.test --connections 1 \
		--interval-ms 200 --duration "$seconds" --sources 192.0.2.52/32 | sed "s/^/PROBE $name h3 /" &
}
kit() {
	local name=$1 seconds=$2
	shift 2
	timeout -k 5 $((seconds + 30)) "$BIN/stresskit" --duration "$seconds" "$@" | sed "s/^/RESULT $name /"
}
attack() {
	local name=$1
	shift
	probes "$name"
	kit "$name" "$C" "$@"
	wait
}
# A phase longer than the default, for limits that act only after it.
long_attack() {
	local name=$1 seconds=$2
	shift 2
	probes "$name" "$seconds"
	kit "$name" "$seconds" "$@"
	wait
}
hping() {
	local name=$1
	shift
	probes "$name"
	timeout -k 5 -s INT "$C" hping3 -q "$@" "$TARGET" 2>&1 | grep 'packets tra' | sed "s/^/RESULT $name /"
	wait
}

idle() { probes idle; wait; }
phase idle idle

# Connection exhaustion.
phase slowloris attack slowloris --mode slowloris --target "$TARGET:80" --host e2e.test \
	--connections 4000 --sources 198.18.16.0/20 --trickle-ms 3000
phase idle-tls attack idle-tls --mode idle-tls --target "$TARGET:443" --host e2e.test \
	--connections 4000 --sources 198.18.32.0/20
phase idle-tcp-one-source attack idle-tcp-one-source --mode idle --target "$TARGET:80" \
	--host e2e.test --connections 2000 --sources 198.18.48.7/32
phase slow-body attack slow-body --mode slow-body --target "$TARGET:80" --host shop.test \
	--connections 2000 --sources 198.18.64.0/20 --trickle-ms 1000
# A reader is judged once the grace and one 30-second window of waiting on it have passed.
phase slow-read long_attack slow-read 60 --mode slow-read --target "$TARGET:80" --host bench.test \
	--path /big.bin --connections 1000 --sources 198.18.80.0/20 --trickle-ms 2000

# HTTP/2 frame abuse and capacity.
phase h2-rapid-reset attack h2-rapid-reset --mode h2-rapid-reset --target "$TARGET:443" \
	--host e2e.test --connections 256 --sources 198.18.96.0/22
phase h2-continuation attack h2-continuation --mode h2-continuation --target "$TARGET:443" \
	--host e2e.test --connections 256 --sources 198.18.100.0/22
phase h2-ping attack h2-ping --mode h2-ping --target "$TARGET:443" --host e2e.test \
	--connections 256 --sources 198.18.104.0/22
phase h2-settings attack h2-settings --mode h2-settings --target "$TARGET:443" --host e2e.test \
	--connections 256 --sources 198.18.108.0/22
phase h2-capacity attack h2-capacity --mode h2-requests --target "$TARGET:443" --host bench.test \
	--connections 32 --streams 32 --sources 198.18.112.0/24

# QUIC.
phase h3-capacity attack h3-capacity --mode h3-requests --target "$TARGET:443" --host bench.test \
	--connections 128 --sources 198.18.113.0/24
phase quic-handshake-flood attack quic-handshake-flood --mode quic-handshake \
	--target "$TARGET:443" --host e2e.test --connections 256 --sources 198.18.114.0/23

# L3/L4 floods that the original load test does not send.
phase ack-flood hping ack-flood --flood -A -p 443 --rand-source
phase rst-flood hping rst-flood --flood -R -p 443 --rand-source
phase xmas-flood hping xmas-flood --flood -F -S -R -P -A -U -p 80 --rand-source
phase icmp-flood hping icmp-flood --flood --icmp -d 1000 --rand-source
phase fragment-flood hping fragment-flood --flood --udp -f -d 1400 -p 53 --rand-source
phase syn-closed-port hping syn-closed-port --flood -S -p 22 --rand-source
phase udp-one-source-ports hping udp-one-source-ports --flood --udp -p ++1000 -a 198.18.201.1
phase ack-one-source hping ack-one-source --flood -A -p 443 -a 198.18.201.2

multi_vector() {
	probes multi-vector
	timeout -k 5 -s INT "$C" hping3 -q --flood -S -p 443 --rand-source "$TARGET" >/dev/null 2>&1 &
	timeout -k 5 -s INT "$C" hping3 -q --flood --udp -p 443 -d 200 --rand-source "$TARGET" >/dev/null 2>&1 &
	kit multi-vector-slowloris "$C" --mode slowloris --target "$TARGET:80" --host e2e.test \
		--connections 2000 --sources 198.18.120.0/21 --trickle-ms 3000 &
	kit multi-vector-rapid-reset "$C" --mode h2-rapid-reset --target "$TARGET:443" \
		--host e2e.test --connections 128 --sources 198.18.116.0/22 &
	kit multi-vector-bot "$C" --mode bot --target "$TARGET:80" --host e2e.test --random-query \
		--fresh --connections 256 --sources 198.19.64.0/18
	wait
}
phase multi-vector multi_vector

# A browser-shaped botnet: tens of thousands of sources, each far below any per-client limit, every
# request a cache miss on a proxied site at the defaults.
botnet() {
	local name=$1 seconds=$2
	shift 2
	probes "$name" "$seconds"
	kit "$name" "$seconds" "$@"
	wait
}
phase botnet-cache-bust botnet botnet-cache-bust $((C * 4)) --mode bot --target "$TARGET:80" \
	--host shop.test --random-query --fresh --connections 512 --sources 198.18.128.0/17
phase botnet-https botnet botnet-https $((C * 3)) --mode bot --target "$TARGET:443" --https \
	--host e2e.test --random-query --fresh --connections 512 --sources 198.19.128.0/17

origin_down() {
	probes origin-down
	kit origin-down-cached "$C" --mode bot --target "$TARGET:80" --host cache.test \
		--path /asset.css --connections 64 --sources 198.19.10.0/24 &
	kit origin-down-uncached "$C" --mode bot --target "$TARGET:80" --host cache.test \
		--random-query --connections 64 --sources 198.19.11.0/24 &
	sleep 5
	echo "NOTE origin-down $(control origin-stop) at $(now)"
	sleep 10
	echo "NOTE origin-down $(control origin-start) at $(now)"
	wait
}
phase origin-down origin_down

reload_under_load() {
	probes reload-under-load
	timeout -k 5 $((C + 30)) "$BIN/loadgen" --mode http --target "$TARGET:80" --host bench.test \
		--connections 128 --duration "$C" --sources 198.19.20.0/22 | sed "s/^/RESULT reload-under-load /" &
	sleep 3
	echo "NOTE reload-under-load $(control xdp-reload) at $(now)"
	sleep 5
	echo "NOTE reload-under-load $(control l7-reload) at $(now)"
	sleep 5
	echo "NOTE reload-under-load bans before restart $(control bans)"
	echo "NOTE reload-under-load $(control l7-restart) at $(now)"
	sleep 3
	echo "NOTE reload-under-load bans after restart $(control bans)"
	wait
}
phase reload-under-load reload_under_load

soak() {
	probes soak "$SOAK"
	kit soak-bot "$SOAK" --mode bot --target "$TARGET:80" --host bench.test --random-query \
		--connections 64 --interval-ms 100 --sources 198.19.30.0/24 &
	kit soak-h3 "$SOAK" --mode h3-requests --target "$TARGET:443" --host bench.test \
		--connections 32 --interval-ms 100 --sources 198.19.31.0/24 &
	kit soak-h2 "$SOAK" --mode h2-requests --target "$TARGET:443" --host bench.test \
		--connections 8 --streams 8 --interval-ms 50 --sources 198.19.32.0/24 &
	timeout -k 5 -s INT "$SOAK" hping3 -q -i u200 -S -p 443 --rand-source "$TARGET" 2>&1 |
		grep 'packets tra' | sed "s/^/RESULT soak-syn /"
	wait
}
phase soak soak

echo "ATTACKER done"
control done >/dev/null
sleep 20
