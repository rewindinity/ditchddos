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

# For what waits on L7's periodic check, which runs every 30 seconds.
eventually_slow() {
	for _ in $(seq 1 400); do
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
api_has() { api "$API/cluster/v1/xdp/bans" | grep -Eq "$1"; }
dropped_packets_recorded() { api "$API/cluster/v1/xdp/bans" | grep -Eq '"dropped_packets":[1-9]'; }
metrics_has() { curl -s --max-time 2 http://127.0.0.1:9100/metrics | grep -Eq "$1"; }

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
		output_has 'v0: attached (native)' xdp attach -B -o "$OBJECT" v0
	for map in xdp_banlist_v4 xdp_banlist_v6 xdp_cidr_v4 xdp_cidr_v6 xdp_presets_config xdp_stats \
		xdp_limits xdp_amp_ports; do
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
		output_has 'v0: reloaded (native)' xdp attach -B -o "$OBJECT" v0
	check "bans survive a reload" unreachable
	check "presets survive a reload" output_has 'preset ratelimit     on' xdp status

	xdp detach
	check "detaching stops filtering" reachable
	check "maps stay pinned after detaching" output_has '10.99.0.2' xdp bans
	check "status reports nothing is attached" output_has 'attached: none' xdp status
	xdp attach -B -o "$OBJECT" v0 >/dev/null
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
	check "set ids of the L7 sync are refused" output_has 'belong to the L7 sync' \
		xdp cidr add geoblock 10.99.0.0/24 32768

	xdp attach -o "$OBJECT" v0 >/dev/null
	xdp ban 10.99.0.2
	check "local address space is whitelisted by default" reachable
	xdp cidr del 10.0.0.0/8
	check "without the whitelist the ban applies" unreachable
	xdp unban 10.99.0.2

	check "a typo in a ban duration is refused" output_has 'invalid duration' xdp ban 10.99.0.9 6O
	check "the refused ban was not stored" unbanned 10.99.0.9

	ip link add s0 type veth peer name s1
	check "a second interface attaches" output_has 's0: attached' xdp attach -B -o "$OBJECT" s0
	ip link del s0
	check "a vanished interface shows as stale" output_has 'stale: link_s0' xdp status
	ip link add s0 type veth peer name s1
	check "a dead link is replaced" output_has 's0: attached' xdp attach -B -o "$OBJECT" s0
	ip link del s0
	xdp detach s0

	printf '# comment\n10.99.0.0/24 ; note\nnot-a-prefix\n' >/tmp/set.cidr
	check "a .cidr file loads" output_has 'loaded 1 prefixes .*1 invalid' \
		xdp cidr load malicious 2 /tmp/set.cidr
	check "a loaded file blocks" unreachable
	xdp cidr del 10.99.0.0/24
	xdp cidr add manual 10.99.0.0/24
	check "a manual block drops without any preset switched on" unreachable
	check "it counts in its own cell" output_has 'drop_manual_block *[1-9]' xdp status
	xdp cidr del 10.99.0.0/24
	xdp preset geoblock off
	check "drops are counted per preset" output_has 'drop_malicious *[1-9]' xdp status

	check "the reply boundary comes from the kernel" output_has 'limit amp_ephemeral *32768' xdp status
	xdp limit icmp_pps 1 icmp_burst 2
	check "limits can be changed live" output_has 'limit icmp_pps *1$' xdp limit
	sleep 3
	client ping -c 8 -i 0.02 -W 1 -q 10.99.0.1 >/dev/null 2>&1
	check "an echo flood is metered on real packets" output_has 'drop_icmp *[1-9]' xdp status
	xdp limit icmp_pps 100 icmp_burst 200
	check "ping works again under the default budget" reachable
	check "a fragmented ping survives the fragment filter" \
		client ping -c 1 -W 2 -q -s 4000 10.99.0.1
	check "an IPv6 fragmented ping survives too" client ping -6 -c 1 -W 2 -q -s 4000 fd99::1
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
    "uptime_monitor": { "enabled": true, "verify_mode": "ua_only" },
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
	check "the API names the rule that banned" api_has '"creator":\{"kind":"rule","rule":"[^"]+"\}'
	check "the API fills in dropped packets" eventually dropped_packets_recorded
	check "metrics report XDP enforcement" metrics_has '^ditchddos_xdp_enforced 1$'
	check "metrics count the ban by preset" metrics_has '^ditchddos_bans_active\{preset="ditchddos"\} 1$'
	check "metrics break XDP drops down by preset" \
		metrics_has '^ditchddos_xdp_dropped_packets_total\{preset="ditchddos"\} [1-9]'
	check "metrics count the full-drop rule" \
		metrics_has '^ditchddos_requests_total\{domain="e2e.test",action="full-drop",rule="[^"]+"\} 1$'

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
	check "metrics admit nothing is enforced" metrics_has '^ditchddos_xdp_enforced 0$'
	check "full-drop bans while detached" status_is 403 /.env
	check "L7 rejects the banned client itself" status_is 403 /
	xdp attach -B -o "$OBJECT" v0 >/dev/null
	check "attaching hands the ban back to L3" eventually times_out
	xdp detach
	check "detaching hands it to L7 again" eventually status_is 403 /
	api -X DELETE "$API/cluster/v1/xdp/bans/10.99.0.2" >/dev/null
	check "unbanning lets the client back in at L7" status_is 200 /
	kill -9 "$node"
	wait "$node" 2>/dev/null

	xdp attach -B -o "$OBJECT" v0 >/dev/null
	rm -rf "$PINS"
	xdp attach -B -o "$OBJECT" v0 >/dev/null
	"$BIN/ditchddos" --waf-only --base-dir /tmp/l7 >/tmp/l7/log 2>&1 &
	node=$!
	check "L7 starts on recreated maps" eventually status_is 200 /
	rm -rf "$PINS"
	xdp attach -B -o "$OBJECT" v0 >/dev/null
	check "the API notices stale descriptors after pins are wiped" api_has '"enforced":false'
	kill -9 "$node"
	wait "$node" 2>/dev/null
}

config_list() { sed -z -i "s/\"$1\": *\[[^]]*\]/\"$1\": [$2]/" /tmp/l7/config.json; }
config_flag() { sed -i "s/\"$1\": *[a-z]*/\"$1\": $2/" /tmp/l7/config.json; }
config_monitors() { sed -i "s/\"verify_mode\": *\"[a-z_]*\"/\"verify_mode\": \"$1\"/" /tmp/l7/config.json; }
push_config() {
	api -X PUT -H 'Content-Type: application/json' --data-binary @/tmp/l7/config.json \
		"$API/cluster/v1/config" >/dev/null
}
push_set() {
	api -X PUT --data-binary "$3" "$API/cluster/v1/files/$1/$2" >/dev/null
	api -X POST "$API/cluster/v1/reload" >/dev/null
}
start_l7() {
	NO_COLOR=1 RUST_LOG=warn,ditchddos_l7=info "$BIN/ditchddos" --waf-only --base-dir /tmp/l7 \
		>/tmp/l7/log 2>&1 &
	node=$!
	eventually api_answers
}
api_answers() { api "$API/cluster/v1/state" | grep -q node_id; }
stop_l7() {
	kill -9 "$node"
	wait "$node" 2>/dev/null
}

scenario_set_sync() {
	mkdir -p /tmp/l7/ipsets/geoip /tmp/l7/ipsets/malicious
	echo 10.99.0.0/24 >/tmp/l7/ipsets/geoip/XX.cidr
	config_list xdp_geoblock_sets '"XX"'
	config_flag preset_geoblock true

	check "the node reads a set before it starts" start_l7
	check "a set selected in config.json blocks from startup" eventually unreachable
	check "the sync reports what it loaded" output_has 'Synced the XDP sets' cat /tmp/l7/log

	config_list xdp_geoblock_sets ''
	push_config
	check "deselecting a set lifts it in real time" eventually reachable
	config_list xdp_geoblock_sets '"XX"'
	push_config
	check "selecting a set blocks in real time" eventually unreachable

	push_set geoip YY.cidr 10.99.0.0/24
	config_list xdp_geoblock_sets '"XX","YY"'
	push_config
	config_list xdp_geoblock_sets '"YY"'
	push_config
	sleep 0.5
	check "a prefix shared by two sets survives losing one" unreachable
	config_list xdp_geoblock_sets ''
	push_config
	check "it goes with the last set that held it" eventually reachable

	push_set malicious bad.cidr 10.99.0.2/32
	config_list xdp_geoblock_sets '"XX"'
	config_list xdp_malicious_sets '"bad"'
	push_config
	eventually unreachable
	config_flag preset_malicious false
	push_config
	sleep 0.5
	check "a disabled preset does not hide an enabled one" unreachable
	config_flag preset_malicious true
	config_list xdp_malicious_sets ''
	push_config

	push_set geoip XX.cidr 192.0.2.0/24
	check "an uploaded file replaces its prefixes in real time" eventually reachable

	push_set malicious broad.cidr 0.0.0.0/0
	config_list xdp_malicious_sets '"broad"'
	push_config
	sleep 0.5
	check "a list cannot block the whole internet" reachable
	check "and the node says so" output_has 'too_broad: 1' cat /tmp/l7/log
	config_list xdp_malicious_sets ''
	push_config

	push_set geoip XX.cidr 10.99.0.0/24
	eventually unreachable
	xdp cidr add pass 10.99.0.2/32
	check "an operator whitelist beats a synced set" reachable
	config_list xdp_geoblock_sets ''
	push_config
	config_list xdp_geoblock_sets '"XX"'
	push_config
	sleep 0.5
	check "the sync leaves operator entries alone" reachable
	xdp cidr del 10.99.0.2/32
	check "the set applies again without the whitelist" unreachable

	push_set uptime monitors.cidr 10.99.0.2/32
	config_monitors ip_only
	push_config
	check "a monitor verified by address passes geoblocking at L3" eventually reachable
	config_monitors ua_only
	push_config
	check "a monitor verified by its agent alone gets no L3 whitelist" eventually unreachable

	stop_l7
	check "synced sets stay enforced with L7 dead" unreachable
	config_list xdp_geoblock_sets ''
	start_l7
	check "a restart removes what was deselected while it was down" eventually reachable
	stop_l7
}

scenario_presets_from_l7() {
	start_l7
	config_flag preset_icmp false
	push_config
	check "a pushed config switches a filter preset off" \
		eventually output_has 'preset icmp *off' xdp status
	config_flag preset_icmp true
	push_config
	check "and back on" eventually output_has 'preset icmp *on' xdp status

	xdp limit icmp_pps 1 icmp_burst 1
	sleep 2
	client ping -c 6 -i 0.02 -W 1 -q 10.99.0.1 >/dev/null 2>&1
	xdp limit icmp_pps 100 icmp_burst 200
	check "drops without a ban reach the API total" api_has '"dropped_total":[1-9]'

	xdp ban 10.99.0.9 600
	check "a CLI ban is listed as made with the CLI" api_has '"ip":"10.99.0.9"[^}]*"kind":"cli"'
	xdp unban 10.99.0.9 >/dev/null

	check "without xdp.limits the CLI tuning stays" output_has 'limit syn_pps *200$' xdp limit
	sed 's/"xdp": {/"xdp": { "limits": { "syn_pps": 333, "syn_burst": 666, "amp_ports": [53, 123] },/' \
		/tmp/l7/config.json >/tmp/l7/limits.json
	api -X PUT -H 'Content-Type: application/json' --data-binary @/tmp/l7/limits.json \
		"$API/cluster/v1/config" >/dev/null
	check "pushed limits reach the map" eventually output_has 'limit syn_pps *333$' xdp limit
	check "the API reports them as managed" \
		eventually xdp_status_has '"limits_managed":true'
	check "the API reports the configured reflector ports" xdp_status_has '"amp_ports":\[53,123\]'
	check "the API names the attached interface" xdp_status_has '"interfaces":\["v0"\]'
	check "the API reports what each set loaded" xdp_status_has '"sets":\[\{"name":"manual"'
	xdp limit syn_pps 5
	check "the periodic check undoes a CLI change to a managed limit" \
		eventually_slow output_has 'limit syn_pps *333$' xdp limit
	api -X PUT --data-binary '{"syn_burst": 999}' "$API/cluster/v1/xdp/limits" >/dev/null
	check "a node override reaches the map" eventually output_has 'limit syn_burst *999$' xdp limit
	check "the override is kept on the node" output_has '"syn_burst": 999' cat /tmp/l7/config.json
	api -X PUT --data-binary @/tmp/l7/limits.json -H 'Content-Type: application/json' \
		"$API/cluster/v1/config" >/dev/null
	check "a later push keeps the override" xdp_status_has '"node_limits":\{"syn_burst":999\}'
	api -X PUT --data-binary 'null' "$API/cluster/v1/xdp/limits" >/dev/null
	push_config
	check "dropping xdp.limits leaves the map as it was" \
		eventually output_has 'limit syn_burst *666$' xdp limit
	sleep 1
	check "and the map is no longer rewritten" output_has 'limit syn_pps *333$' xdp limit
	xdp limit syn_pps 200 syn_burst 400
	for port in 7 11 13 17 19 69 111 137 161 177 389 500 520 623 1434 1900 3283 3702 5093 \
		5351 5353 5683 10001 11211 27015 30718 32414 33848 37810; do
		xdp amp add "$port"
	done
	stop_l7
}

xdp_status_has() { api "$API/cluster/v1/xdp/status" | grep -Eq "$1"; }

push_bans() {
	api -X PUT --data-binary "{\"bans\":[$1]}" "$API/cluster/v1/files/bans/bans.json" >/dev/null
	api -X POST "$API/cluster/v1/reload" >/dev/null
}
manual_ban() {
	printf '{"target":"%s","expires_at":%s,"note":"vm","scope":%s,"created_at":1}' "$1" "$2" "$3"
}

scenario_manual_bans() {
	start_l7
	push_bans "$(manual_ban 10.99.0.0/24 null '"all"')"
	check "a pushed manual block drops real packets" eventually unreachable
	push_bans "$(manual_ban 10.99.0.0/24 null '["elsewhere"]')"
	check "a block scoped to another node is lifted here" eventually reachable

	push_bans "$(manual_ban 10.99.0.2 null '"all"')"
	check "a pushed manual ban drops real packets" eventually unreachable
	check "it is listed as a manual ban" output_has '10.99.0.2 .*manual .*permanent' xdp bans
	stop_l7
	check "manual bans stay enforced with L7 dead" unreachable

	rm -rf "$PINS"
	xdp attach -B -o "$OBJECT" v0 >/dev/null
	check "wiped maps forget the ban, as after a reboot" reachable
	start_l7
	check "the node puts its listed ban back on start" eventually unreachable

	push_bans "$(manual_ban 10.99.0.0/24 $(($(printf '%(%s)T') + 3)) '"all"')"
	check "an expiring block drops at first" eventually unreachable
	check "the sweeper takes it out of the trie once it expires" eventually_slow reachable
	push_bans "$(manual_ban 10.99.0.2 null '"all"')"
	eventually unreachable
	push_bans ''
	check "an emptied list lifts the ban" eventually reachable
	stop_l7
}

setup_network
scenario_datapath
scenario_standalone
scenario_rust_maps
scenario_l7
scenario_set_sync
scenario_presets_from_l7
scenario_manual_bans

echo "failures: $failures"
[ "$failures" -eq 0 ]
