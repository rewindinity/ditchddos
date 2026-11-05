#!/usr/bin/bash
# The attacking side of load-test.sh. Floods come from 198.18.0.0/15, routed locally so that any
# address in it can be bound; the probe of legitimate traffic comes from 192.0.2.50.
set -u

LOADGEN=/opt/ditchddos/bin/loadgen
TARGET=192.0.2.1
SECONDS_PER_PHASE=${SECONDS_PER_PHASE:-20}

nic=$(for dev in /sys/class/net/*; do [ -e "$dev/device" ] && basename "$dev"; done | head -n 1)
ip addr add 192.0.2.2/24 dev "$nic"
ip addr add 192.0.2.50/32 dev "$nic"
ip link set "$nic" up
ip route add local 198.18.0.0/15 dev lo
ulimit -n 1048576

for _ in $(seq 1 600); do
	curl -s -o /dev/null --max-time 1 -H 'Host: bench.test' "http://$TARGET/" && break
	sleep 0.5
done
sleep 5

now() { date +%s.%N; }
phase() {
	local name=$1
	shift
	echo "PHASE $name start $(now)"
	"$@"
	echo "PHASE $name end $(now)"
	sleep 5
}
loadgen() {
	local name=$1
	shift
	"$LOADGEN" --duration "$SECONDS_PER_PHASE" "$@" | sed "s/^/RESULT $name /"
}
# Five requests a second on fresh connections, below the default rate limit.
probe() {
	"$LOADGEN" --mode http --target "$TARGET:80" --host e2e.test --connections 1 --fresh \
		--interval-ms 200 --duration "$SECONDS_PER_PHASE" --sources 192.0.2.50/32 |
		sed "s/^/PROBE $1 /"
}
hping() {
	local name=$1
	shift
	probe "$name" &
	timeout -s INT "$SECONDS_PER_PHASE" hping3 -q "$@" "$TARGET" 2>&1 |
		grep 'packets tra' | sed "s/^/RESULT $name /"
	wait
}
under_probe() {
	local name=$1
	shift
	probe "$name" &
	loadgen "$name" "$@"
	wait
}

phase idle sleep "$SECONDS_PER_PHASE"
phase http-capacity loadgen http-capacity --mode http --target "$TARGET:80" \
	--host bench.test --connections 256 --sources 198.18.0.0/22
phase https-capacity loadgen https-capacity --mode https --target "$TARGET:443" \
	--host bench.test --connections 256 --sources 198.18.4.0/22
phase tls-handshake loadgen tls-handshake --mode tls-handshake --target "$TARGET:443" \
	--host bench.test --connections 256 --sources 198.18.8.0/22
# Few enough sources that each returns after being limited, so the bans move the flood to XDP.
phase http-flood under_probe http-flood --mode http --target "$TARGET:80" \
	--host e2e.test --connections 256 --sources 198.19.0.0/24
phase syn-flood hping syn-flood --flood -S -p 443 --rand-source
# Slow enough that the link carries the SYN-ACKs too, which tells the link's limit from the target's.
phase syn-flood-paced hping syn-flood-paced -i u10 -S -p 443 --rand-source
phase syn-flood-one-source hping syn-flood-one-source --flood -S -p 443 -a 198.18.200.1
phase udp-amplification hping udp-amplification --flood --udp -s 53 -k -p 9999 -d 512 \
	--rand-source
phase udp-443 hping udp-443 --flood --udp -p 443 -d 200 --rand-source
echo "ATTACKER done"
