#!/usr/bin/bash
set -u

BIN=/ditchddos
OBJECT=$BIN/ditchddos_kern.o
PINS=/sys/fs/bpf/ditchddos
API_KEY=0123456789abcdef0123456789abcdef0123456789abcdef
API=http://127.0.0.1:9443
failures=0

xdp() { "$BIN/ditchddos-xdp" "$@"; }
client() { ip netns exec client "$@"; }
reachable() { client ping -c 1 -W 1 -q 10.99.0.1 >/dev/null 2>&1; }
reachable_v6() { client ping -6 -c 1 -W 1 -q fd99::1 >/dev/null 2>&1; }
unreachable() { ! reachable; }
unreachable_v6() { ! reachable_v6; }
unbanned() { ! xdp bans | grep -q "$1"; }

check() {
	local description=$1
	shift
	if "$@"; then
		echo "ok   $description"
	else
		echo "FAIL $description"
		failures=$((failures + 1))
	fi
}

output_has() {
	local needle=$1
	shift
	"$@" 2>&1 | grep -q -- "$needle"
}

eventually() {
	for _ in $(seq 1 50); do
		"$@" && return 0
		sleep 0.1
	done
	return 1
}

request() {
	client curl -s -o /dev/null -w '%{http_code}' --max-time 2 \
		-H 'Host: e2e.test' "http://10.99.0.1:8080$1"
}

status_is() { [ "$(request "$2")" = "$1" ]; }
times_out() { ! client curl -s -o /dev/null --max-time 2 -H 'Host: e2e.test' http://10.99.0.1:8080/; }
api() { curl -s --max-time 2 -H "Authorization: Bearer $API_KEY" "$@"; }
api_has() { api "$API/cluster/v1/xdp/bans" | grep -q "$1"; }
dropped_packets_recorded() { api "$API/cluster/v1/xdp/bans" | grep -Eq '"dropped_packets":[1-9]'; }

push_preset_ditchddos() {
	sed -i "s/\"preset_ditchddos\": *[a-z]*/\"preset_ditchddos\": $1/" /tmp/l7/config.json
	api -X PUT -H 'Content-Type: application/json' --data-binary @/tmp/l7/config.json \
		"$API/cluster/v1/config" >/dev/null
}

setup_network() {
	insmod "$BIN/veth.ko"
	ip netns add client
	ip link add v0 type veth peer name v1
	ip link set v1 netns client
	ip addr add 10.99.0.1/24 dev v0
	ip addr add fd99::1/64 dev v0 nodad
	ip link set v0 up
	client ip addr add 10.99.0.2/24 dev v1
	client ip addr add fd99::2/64 dev v1 nodad
	client ip link set v1 up
	client ip link set lo up
}

scenario_datapath() {
	check "datapath checks through BPF_PROG_TEST_RUN" "$BIN/datapath_test" "$OBJECT"
}

scenario_standalone() {
	check "traffic flows before attaching" reachable
	check "the verifier accepts the object in native mode" \
		output_has 'v0: attached (native)' xdp attach -o "$OBJECT" v0
	for map in xdp_banlist_v4 xdp_banlist_v6 xdp_cidr_v4 xdp_cidr_v6 xdp_presets_config xdp_stats; do
		check "$map is pinned" test -e "$PINS/$map"
	done
	check "first attach seeds the default presets" output_has 'preset malicious     on' xdp status
	check "geoblock starts disabled" output_has 'preset geoblock      off' xdp status
	check "clean traffic passes with the filter attached" reachable

	xdp ban 10.99.0.2
	check "a v4 ban drops real packets after the loader exited" unreachable
	check "the ban counts its drops" output_has '10.99.0.2 .*manual .*permanent *[1-9]' xdp bans

	xdp ban fd99::2 60 ratelimit
	check "a v6 ban drops real packets" unreachable_v6
	check "a v6 ban lists its preset and TTL" output_has 'fd99::2 .*ratelimit' xdp bans
	xdp preset ratelimit off
	check "disabling a preset releases its bans at once" reachable_v6
	xdp preset ratelimit on
	check "enabling the preset restores them" unreachable_v6
	xdp unban fd99::2
	check "unban lifts a v6 ban" reachable_v6

	check "a second attach swaps the program in place" \
		output_has 'v0: reloaded (native)' xdp attach -o "$OBJECT" v0
	check "bans survive a reload" unreachable
	check "presets survive a reload" output_has 'preset ratelimit     on' xdp status

	xdp detach
	check "detaching stops filtering" reachable
	check "maps stay pinned after detaching" output_has '10.99.0.2' xdp bans
	check "status reports nothing is attached" output_has 'attached: none' xdp status
	xdp attach -o "$OBJECT" v0 >/dev/null
	check "re-attaching enforces the kept bans" unreachable
	xdp unban 10.99.0.2
	check "unban lifts a v4 ban" reachable

	xdp preset geoblock on
	xdp cidr add geoblock 10.99.0.0/24 1
	check "a geoblock prefix drops" unreachable
	xdp cidr add pass 10.99.0.2/32
	check "a longer whitelist prefix wins" reachable
	xdp cidr del 10.99.0.2/32
	xdp cidr del 10.99.0.0/24
	check "removing the prefix restores traffic" reachable
	check "a typo in a ban duration is refused" output_has 'invalid duration' xdp ban 10.99.0.9 6O
	check "the refused ban was not stored" unbanned 10.99.0.9

	ip link add s0 type veth peer name s1
	check "a second interface attaches" output_has 's0: attached' xdp attach -o "$OBJECT" s0
	ip link del s0
	check "a vanished interface shows as stale" output_has 'stale: link_s0' xdp status
	ip link add s0 type veth peer name s1
	check "a dead link is replaced" output_has 's0: attached' xdp attach -o "$OBJECT" s0
	ip link del s0
	xdp detach s0

	printf '# comment\n10.99.0.0/24 ; note\nnot-a-prefix\n' >/tmp/set.cidr
	check "a .cidr file loads" output_has 'loaded 1 prefixes .*1 invalid' \
		xdp cidr load malicious 2 /tmp/set.cidr
	check "a loaded file blocks" unreachable
	xdp cidr del 10.99.0.0/24
	xdp preset geoblock off
	check "drops are counted per preset" output_has 'drop_malicious *[1-9]' xdp status
}

scenario_rust_maps() {
	check "Rust opens and drives the pinned maps" \
		env DITCHDDOS_TEST_PIN_DIR="$PINS" "$BIN/xdp_pinned" --ignored --test-threads=1 --nocapture
}

scenario_l7() {
	mkdir -p /tmp/l7/site
	echo hello >/tmp/l7/site/index.html
	cat >/tmp/l7/config.json <<JSON
{
  "listeners": { "http_bind": "0.0.0.0:8080", "https_bind": "127.0.0.1:8443" },
  "cluster": { "api_key": "$API_KEY" },
  "xdp": { "preset_ditchddos": true },
  "domains": [{
    "domain": "e2e.test",
    "mode": { "type": "static", "root_dir": "/tmp/l7/site" },
    "optimization": { "cache_enabled": false },
    "waf": { "anti_bot": { "cli_tools_action": "pass" } }
  }]
}
JSON
	NO_COLOR=1 RUST_LOG=warn,ditchddos_l7=info "$BIN/ditchddos" --waf-only --base-dir /tmp/l7 \
		>/tmp/l7/log 2>&1 &
	local node=$!

	check "L7 starts on the pinned maps" eventually status_is 200 /
	check "L7 sees the attached interface" output_has 'Opened the pinned eBPF maps' cat /tmp/l7/log

	check "a full-drop rule answers 403" status_is 403 /.env
	check "the client is then dropped at L3" eventually times_out
	check "the API lists the ban" api_has '"ip":"10.99.0.2"'
	check "the API reports real enforcement" api_has '"enforced":true'
	check "the API lists the preset" api_has '"preset":"ditchddos"'
	check "the API fills in dropped packets" eventually dropped_packets_recorded

	push_preset_ditchddos false
	check "a pushed config disables the preset in real time" eventually status_is 200 /
	push_preset_ditchddos true
	check "a pushed config enables it again" eventually times_out

	api -X DELETE "$API/cluster/v1/xdp/bans/10.99.0.2" >/dev/null
	check "the API unbans at L3" eventually status_is 200 /

	check "full-drop bans again" status_is 403 /.env
	check "the client is dropped again" eventually times_out
	api -X DELETE "$API/cluster/v1/xdp/presets/ditchddos" >/dev/null
	check "flushing the preset releases the client" eventually status_is 200 /

	check "full-drop bans before L7 dies" status_is 403 /.env
	check "the client is dropped before L7 dies" eventually unreachable
	kill -9 "$node"
	wait "$node" 2>/dev/null
	check "L3 keeps dropping with L7 dead" unreachable
	xdp flush ditchddos >/dev/null
	check "the CLI manages L7's bans with L7 dead" reachable

	xdp detach
	"$BIN/ditchddos" --waf-only --base-dir /tmp/l7 >/tmp/l7/log 2>&1 &
	node=$!
	check "L7 restarts while detached" eventually status_is 200 /
	check "L7 warns when nothing is attached" output_has 'not attached to any interface' cat /tmp/l7/log
	check "the API admits nothing is enforced" api_has '"enforced":false'
	kill -9 "$node"
	wait "$node" 2>/dev/null

	xdp attach -o "$OBJECT" v0 >/dev/null
	rm -rf "$PINS"
	xdp attach -o "$OBJECT" v0 >/dev/null
	"$BIN/ditchddos" --waf-only --base-dir /tmp/l7 >/tmp/l7/log 2>&1 &
	node=$!
	check "L7 starts on recreated maps" eventually status_is 200 /
	rm -rf "$PINS"
	xdp attach -o "$OBJECT" v0 >/dev/null
	check "the API notices stale descriptors after pins are wiped" api_has '"enforced":false'
	kill -9 "$node"
	wait "$node" 2>/dev/null
}

setup_network
scenario_datapath
scenario_standalone
scenario_rust_maps
scenario_l7

echo "failures: $failures"
[ "$failures" -eq 0 ]
