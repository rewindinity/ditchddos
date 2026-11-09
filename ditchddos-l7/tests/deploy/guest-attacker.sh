#!/usr/bin/bash
# The attacking side of load-test.sh. Floods come from 198.18.0.0/15, routed locally so that any
# address in it can be bound; the probe of legitimate traffic comes from 192.0.2.50. It drives the
# target's panel for the phases that need a switch thrown there, and serves the big feed.
set -u

LOADGEN=/opt/ditchddos/bin/loadgen
TARGET=192.0.2.1
SECONDS_PER_PHASE=${SECONDS_PER_PHASE:-20}

nic=$(for dev in /sys/class/net/*; do [ -e "$dev/device" ] && basename "$dev"; done | head -n 1)
ip addr add 192.0.2.2/24 dev "$nic"
ip addr add 192.0.2.50/32 dev "$nic"
ip link set "$nic" up
ip route add local 198.18.0.0/15 dev lo
# Everything not bound to a flood address leaves as the probe, Chromium and curl included.
ip route add "$TARGET/32" dev "$nic" src 192.0.2.50
ulimit -n 1048576

# A bitwire-sized list of single addresses, made before any phase so that it costs none of them.
mkdir -p /tmp/feed
python3 - <<'PY'
import random
random.seed(7)
with open("/tmp/feed/big.txt", "w") as out:
    for _ in range(4_600_000):
        out.write(f"{random.randint(1, 223)}.{random.randint(0, 255)}.{random.randint(0, 255)}.{random.randint(1, 254)}\n")
PY
# Started from a subshell, so that it is no job of this shell and the phases' `wait` returns.
(cd /tmp/feed && python3 -m http.server 8000 --bind 192.0.2.2 >/dev/null 2>&1 &)

for _ in $(seq 1 600); do
	curl -s -o /dev/null --max-time 1 -H 'Host: bench.test' "http://$TARGET/" && break
	sleep 0.5
done
sleep 5

now() { date +%s.%N; }
jar=$(mktemp)
panel() {
	curl -sk -b "$jar" -c "$jar" -H 'X-Ditch-Panel: 1' -H 'Content-Type: application/json' \
		"https://$TARGET:8998/api/$1" "${@:2}"
}
panel login -d '{"username":"admin","password":"load-test-admin-password"}' >/dev/null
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
# A real browser solving the challenge; the latency it reports is the time to clearance.
browser_probe() {
	if [ -x "${CHROME:-}" ]; then
		node /opt/ditchddos/test/browser-probe.mjs "$CHROME" https://ua.test/ clearance-ok \
			"$SECONDS_PER_PHASE" | sed "s/^/PROBE $1 /"
	else
		echo "NOTE $1 no Chromium on this host, so no browser probe"
	fi
}
under_attack() {
	panel domains/ua.test/under-attack -d '{"mode":"on"}' >/dev/null
	browser_probe "$1" &
	loadgen "$1" --mode http --target "$TARGET:80" --host ua.test --connections 256 \
		--sources 198.19.1.0/24
	wait
	panel domains/ua.test/under-attack -d '{"mode":"auto"}' >/dev/null
}
# The update is fetched, guarded and synced into XDP while a paced SYN flood runs and the probe
# keeps asking; the note says how the run went.
feed_update() {
	probe "$1" &
	timeout -s INT "$SECONDS_PER_PHASE" hping3 -q -i u10 -S -p 443 --rand-source "$TARGET" 2>&1 |
		grep 'packets tra' | sed "s/^/RESULT $1 /" &
	sleep 2
	panel feeds/bigfeed/update -X POST | python3 -c '
import json, sys
runs = [run for node in json.load(sys.stdin) for run in node.get("result") or []]
record = runs[0].get("record") or {} if runs else {}
outcome = record.get("outcome") or (runs[0].get("error") if runs else "refused")
entries = record.get("entries_after", 0)
took = record.get("duration_ms", 0) / 1000
print(f"NOTE {sys.argv[1]} update {outcome}, {entries:,} entries in {took:.1f} s")
' "$1"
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
# Every miss of one cacheable URL at once: collapsing should leave the origin one request.
phase http-cache-flood under_probe http-cache-flood --mode http --target "$TARGET:80" \
	--host cache.test --path /asset.css --connections 256 --sources 198.18.12.0/22
phase http-flood-under-attack under_attack http-flood-under-attack
phase feed-update feed_update feed-update
echo "ATTACKER done"
