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
# Neighbour discovery was dropped with the ban, so the first echo may wait for it to resolve again.
reachable_v6_again() { client ping -6 -c 3 -i 0.3 -W 2 -q fd99::1 >/dev/null 2>&1; }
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

# Cookie completion needs bpf_sk_assign_tcp_reqsk (6.9) and tcx needs 6.6. Older kernels run the
# SYN proxy as budget_only through clsact, which the checks below then require instead.
read -r release </proc/sys/kernel/osrelease
minor=${release#*.}
kernel=$((${release%%.*} * 1000 + ${minor%%[!0-9]*}))
since() {
	local version=$1
	shift
	if [ "$kernel" -ge "$version" ]; then
		check "$@"
	else
		echo "skip $1 (needs $((version / 1000)).$((version % 1000)))"
	fi
}
before() { [ "$kernel" -lt "$1" ]; }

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
	insmod "$BIN/sch_ingress.ko"
	insmod "$BIN/cls_bpf.ko"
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
	for map in xdp_banlist_v4 xdp_banlist_v6 xdp_cidr_v4 xdp_cidr_v6 xdp_cidr_v4_alt xdp_cidr_v6_alt \
		xdp_cidr_v4_active xdp_cidr_v6_active xdp_presets_config xdp_stats \
		xdp_limits xdp_amp_ports xdp_synproxy_config xdp_synproxy_keys xdp_synproxy_ports \
		xdp_synproxy_stats xdp_syn_validated xdp_syn_validated_v4 xdp_syn_validated_nets \
		xdp_autoban_v4 xdp_autoban_v6 xdp_bucket_synproxy xdp_quic_config xdp_quic_keys \
		xdp_icmp_budget xdp_fw_config xdp_fw_ports xdp_fw_src_rules xdp_fw_flows xdp_fw_forwards \
		xdp_stage_config xdp_observed xdp_targets xdp_profiles xdp_target_lists \
		xdp_target_stats xdp_service_config xdp_service_stats xdp_local_addrs xdp_tcp_flows \
		xdp_tcp_half xdp_service_pending xdp_signatures xdp_signature_stats xdp_samples xdp_destinations \
		xdp_proto_config xdp_proto_stats xdp_bucket_proto xdp_capture_config xdp_capture \
		xdp_capture_budget xdp_capture_scratch prog_xdp_filter; do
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
	check "disabling a preset releases its bans at once" reachable_v6_again
	xdp preset ratelimit on
	check "enabling the preset restores them" unreachable_v6
	xdp unban fd99::2
	check "unban lifts a v6 ban" reachable_v6_again

	check "a second attach swaps the program in place" \
		output_has 'v0: reloaded (native)' xdp attach -B -o "$OBJECT" v0
	check "bans survive a reload" unreachable
	check "presets survive a reload" output_has 'preset ratelimit     on' xdp status

	xdp detach
	# veth leaves XDP mode under the first packet after a detach.
	check "detaching stops filtering" eventually reachable
	check "maps stay pinned after detaching" output_has '10.99.0.2' xdp bans
	check "status reports nothing is attached" output_has 'attached: none' xdp status
	check "an interface without native XDP is reported as generic, with a warning" \
		output_has 'warning: lo runs the filter in generic mode' xdp attach -B -o "$OBJECT" lo
	xdp detach lo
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

	# What earlier versions seeded, and an operator's own entry at an interface prefix.
	xdp cidr add pass 10.0.0.0/8
	xdp cidr add pass fd99::/64 5
	xdp attach -o "$OBJECT" v0 >/tmp/attach.log 2>&1
	check "the old whitelist of private space is removed" \
		output_has '10.0.0.0/8 no longer skips every check' cat /tmp/attach.log
	check "the private prefix of an interface is trusted" \
		output_has 'trusted: 10.99.0.0/24$' cat /tmp/attach.log
	check "loopback and link-local are trusted" \
		eval 'grep -q "trusted: 127.0.0.0/8" /tmp/attach.log && grep -q "trusted: fe80::/10" /tmp/attach.log'
	check "private space no interface uses is not" \
		eval '! grep -Eq "trusted: (192\.168|172\.16|100\.64|10\.0\.0\.0|fc00)" /tmp/attach.log'
	check "an operator's entry at an interface prefix is kept" \
		output_has 'trusted: fd99::/64 keeps the entry' cat /tmp/attach.log
	xdp cidr del fd99::/64
	check "the set id of trusted local space is refused" \
		output_has 'local address space' xdp cidr add trust 10.98.0.0/24 32767

	xdp ban 10.99.0.2
	check "a trusted source skips bans" reachable
	xdp limit icmp_pps 1 icmp_burst 2
	sleep 3
	icmp_before=$(drop_count icmp)
	client ping -c 8 -i 0.02 -W 1 -q 10.99.0.1 >/dev/null 2>&1
	check "a trusted source is still metered" [ "$(drop_count icmp)" -gt "$icmp_before" ]
	xdp limit icmp_pps 100 icmp_burst 200
	check "attach -B withdraws the trust" output_has 'v0: reloaded' xdp attach -B -o "$OBJECT" v0
	check "without the trust the ban applies" unreachable
	xdp unban 10.99.0.2
	check "a trusted prefix is added by hand" eval 'xdp cidr add trust 10.99.0.0/24 && xdp ban 10.99.0.2'
	check "and skips bans like the seeded ones" reachable
	xdp unban 10.99.0.2
	xdp cidr del 10.99.0.0/24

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
	check "the ASN preset starts on" output_has 'preset asn  *on' xdp status
	xdp cidr add asn 10.99.0.0/24
	check "an ASN prefix drops" unreachable
	check "ASN drops count in their own cell" output_has 'drop_asn *[1-9]' xdp status
	xdp preset asn off
	check "switching the ASN preset off lets it through" reachable
	xdp preset asn on
	xdp cidr del 10.99.0.0/24
	xdp preset geoblock off
	check "drops are counted per preset" output_has 'drop_malicious *[1-9]' xdp status

	mkdir -p /etc
	echo 'ditchddos:x:990:' >/etc/group
	chmod 660 "$PINS/link_v0"
	xdp attach -B -o "$OBJECT" v0 >/dev/null
	check "the service group can open the maps" [ "$(stat -c %a:%g "$PINS/xdp_limits")" = 660:990 ]
	check "the links stay with root, also after an older attach" \
		[ "$(stat -c %a "$PINS/link_v0")" = 600 ]
	check "the TC programs stay with root" \
		eval '[ ! -e "$PINS/tc_in_v0" ] || [ "$(stat -c %a "$PINS/tc_in_v0")" = 600 ]'
	rm /etc/group

	check "a byte rate the filter would overflow on is refused" \
		output_has 'rate_bytes must be at most' xdp limit rate_bytes 20000000000
	check "a packet rate too" output_has 'at most' xdp synproxy budget 20000000
	check "the reply boundary comes from the kernel" output_has 'limit amp_ephemeral *32768' xdp status
	xdp limit icmp_pps 1 icmp_burst 2
	check "limits can be changed live" output_has 'limit icmp_pps *1$' xdp limit
	sleep 3
	icmp_before=$(drop_count icmp)
	client ping -c 8 -i 0.02 -W 1 -q 10.99.0.1 >/dev/null 2>&1
	check "an echo flood is metered on real packets" [ "$(drop_count icmp)" -gt "$icmp_before" ]
	xdp limit icmp_pps 100 icmp_burst 200
	check "ping works again under the default budget" reachable
	check "attach seeds the source guard" output_has 'guard ban_after *3000$' xdp guard
	check "a guard burst under its rate is refused" output_has 'pps_burst must be at least' \
		xdp guard pps 10 pps_burst 5
	xdp guard pps 5 pps_burst 5 ban_after 10 ban_window_secs 10 ban_secs 60
	client ping -c 40 -i 0.01 -W 1 -q 10.99.0.1 >/dev/null 2>&1
	check "a source that keeps flooding is banned by the filter" \
		output_has '^10.99.0.2 .*auto:drop_byte_rate' xdp bans
	check "and is cut off" unreachable
	xdp unban 10.99.0.2
	client ping -6 -c 40 -i 0.01 -W 1 -q fd99::1 >/dev/null 2>&1
	check "an IPv6 source is banned with its network" output_has '^fd99::/64 .*auto:' xdp bans
	check "which unbanning the address lifts" \
		output_has 'unbanned its network fd99::/64' xdp unban fd99::2
	xdp guard pps 100000 pps_burst 200000 ban_after 3000 ban_window_secs 10 ban_secs 600
	check "and can be unbanned" reachable
	check "over IPv6 too" reachable_v6_again
	check "a fragmented ping survives the fragment filter" \
		client ping -c 1 -W 2 -q -s 4000 10.99.0.1
	check "an IPv6 fragmented ping survives too" client ping -6 -c 1 -W 2 -q -s 4000 fd99::1
}

synproxy_stat() { xdp synproxy status | sed -n "s/^synproxy $1 \{1,\}//p"; }
stat_at_least() { [ "$(synproxy_stat "$1")" -ge "$2" ] 2>/dev/null; }
stat_at_most() { [ "$(synproxy_stat "$1")" -le "$2" ] 2>/dev/null; }
drop_count() { xdp status | sed -n "s/^packets drop_$1 \{1,\}//p"; }
peer_answers() { [ "$(client curl -s --max-time 3 "$@")" = ok ]; }
peer_negotiated() { grep -q "conn $1 ts=$2 sack=$2 wscale=$2" /tmp/peer.log; }

# veth hands an XDP_TX frame only to a peer that runs XDP itself, so the client side gets a pass
# program. A physical NIC needs nothing of the kind.
peer_xdp() {
	if [ "$1" = on ]; then
		client ip link set dev v1 xdpdrv obj "$BIN/xdp_pass.o" sec xdp
	else
		client ip link set dev v1 xdpdrv off
	fi
}

scenario_synproxy() {
	peer_xdp on
	client ip addr add 10.99.0.3/24 dev v1
	"$BIN/synproxy_peer" serve 9080 >/tmp/peer.log 2>&1 &
	local peer=$!
	xdp attach -B -o "$OBJECT" v0 >/tmp/attach.log 2>&1
	since 6006 "attach puts the TC programs on tcx" output_has 'v0: tc tcx' cat /tmp/attach.log
	since 6009 "this kernel completes cookie handshakes" output_has 'synproxy: cookies' cat /tmp/attach.log
	since 6009 "a fresh node starts in auto and idle" output_has 'synproxy mode auto, idle, cookies' \
		xdp synproxy status
	if before 6009; then
		check "an older kernel reports budget_only" output_has 'synproxy: budget_only' cat /tmp/attach.log
		check "and starts in auto and idle" output_has 'synproxy mode auto, idle, budget_only' \
			xdp synproxy status
	fi
	if before 6006; then
		check "an older kernel puts the TC programs on clsact" output_has 'v0: tc clsact' cat /tmp/attach.log
	fi
	check "80 and 443 are protected by default" output_has 'synproxy ports 80 443$' \
		xdp synproxy status
	check "QUIC validation starts on, without keys" output_has 'quic keys none' xdp status
	xdp synproxy port add 9080
	xdp synproxy on >/dev/null

	check "an IPv4 handshake completes through a cookie" peer_answers http://10.99.0.1:9080/
	since 6009 "TC checked the cookie" stat_at_least cookie_ok 1
	check "timestamps, SACK and window scaling survive the cookie" peer_negotiated ::ffff:10.99.0.2 1
	check "the validated source then goes to the kernel" peer_answers http://10.99.0.1:9080/
	since 6009 "XDP passed it without a cookie" stat_at_least validated_pass 1
	check "an IPv6 handshake completes through a cookie" peer_answers 'http://[fd99::1]:9080/'
	since 6009 "the validated sources are listed" stat_at_least validated 2
	local validated answered=0
	validated=$(synproxy_stat validated)
	for host in $(seq 256 275); do
		client ip addr add "fd99::$(printf %x "$host")/64" dev v1 nodad
		peer_answers --interface "fd99::$(printf %x "$host")" 'http://[fd99::1]:9080/' &&
			answered=$((answered + 1))
		client ip addr del "fd99::$(printf %x "$host")/64" dev v1
	done
	check "twenty addresses of one /64 all complete their handshakes" [ "$answered" -eq 20 ]
	since 6009 "but that /64 holds at most 16 validations" stat_at_most validated $((validated + 15))
	since 6009 "and up to that many" stat_at_least validated $((validated + 15))
	ip -6 route add fd99::/48 dev v0
	validated=$(synproxy_stat validated)
	answered=0
	for net in $(seq 1 17); do
		for host in $(seq 1 16); do
			client ip addr add "fd99:0:0:$net::$host/64" dev v1 nodad
			peer_answers --interface "fd99:0:0:$net::$host" 'http://[fd99::1]:9080/' &&
				answered=$((answered + 1))
			client ip addr del "fd99:0:0:$net::$host/64" dev v1
		done
	done
	ip -6 route del fd99::/48 dev v0
	check "272 addresses of one /48 all complete their handshakes" [ "$answered" -eq 272 ]
	since 6009 "but that /48 holds at most 256 validations" stat_at_most validated $((validated + 240))
	since 6009 "and up to that many" stat_at_least validated $((validated + 240))
	client sysctl -qw net.ipv4.tcp_timestamps=0
	check "a client without timestamps completes too" \
		peer_answers --interface 10.99.0.3 http://10.99.0.1:9080/
	client sysctl -qw net.ipv4.tcp_timestamps=1
	since 6009 "without timestamps the options are lost" peer_negotiated ::ffff:10.99.0.3 0
	check "no cookie handshake failed in the kernel" stat_at_most assign_failed 0

	local bad
	bad=$(synproxy_stat cookie_bad)
	client "$BIN/synproxy_peer" ack random 10.99.0.1 9080 50
	since 6009 "forged ACKs are dropped" eventually stat_at_least cookie_bad $((bad + 50))
	since 6009 "and counted as SYN proxy drops" output_has 'drop_synproxy *[1-9]' xdp status

	local sent dropped
	xdp synproxy budget 100 100
	sleep 1
	sent=$(synproxy_stat synack_sent)
	dropped=$(synproxy_stat budget_drop)
	client "$BIN/synproxy_peer" syn random 10.99.0.1 9080 2000
	sleep 0.3
	check "the budget caps replies to a spoofed flood" stat_at_most synack_sent $((sent + 110))
	since 6009 "the rest of the flood is dropped" stat_at_least budget_drop $((dropped + 1890))
	check "a real client still connects during the budget" \
		peer_answers http://10.99.0.1:9080/

	xdp synproxy off >/dev/null
	ip route add default via 10.99.0.2
	xdp synproxy budget 5 5
	sleep 1
	dropped=$(synproxy_stat egress_drop)
	client "$BIN/synproxy_peer" syn random 10.99.0.1 9080 200
	sleep 0.5
	check "with the proxy off the kernel's own SYN-ACKs are metered" \
		stat_at_least egress_drop $((dropped + 190))
	ip route del default
	xdp synproxy budget 100000 200000

	xdp attach -B -L -o "$OBJECT" v0 >/tmp/attach.log 2>&1
	check "clsact stands in where tcx is not used" output_has 'v0: tc clsact' cat /tmp/attach.log
	xdp synproxy on >/dev/null
	check "a handshake completes through clsact" \
		peer_answers --interface 10.99.0.3 http://10.99.0.1:9080/
	xdp attach -B -o "$OBJECT" v0 >/tmp/attach.log 2>&1
	since 6006 "attaching again moves back to tcx" output_has 'tc: v0 tcx' xdp status
	since 6006 "and leaves no clsact filter behind" [ -z "$(tc filter show dev v0 ingress)" ]
	xdp detach
	check "detaching removes the TC programs" [ -z "$(ls "$PINS" | grep '^tc_')" ]
	xdp attach -B -o "$OBJECT" v0 >/dev/null

	xdp synproxy off >/dev/null
	xdp synproxy auto >/dev/null
	xdp synproxy port del 9080
	kill "$peer"
	wait "$peer" 2>/dev/null
	client ip addr del 10.99.0.3/24 dev v1
	peer_xdp off
}

forwarded() { client curl -s -o /dev/null --max-time "${1:-2}" http://10.98.0.2:9090/; }
observed() { [ "$(xdp status | awk -v n="$1" '$1 == "observed" && $2 == n { print $3 }')" -ge "$2" ] 2>/dev/null; }
drops() { xdp status | awk -v n="$1" '$1 == "packets" && $2 == n { print $3 }'; }

# A server behind this host, which routes to it and terminates nothing.
scenario_forward() {
	ip netns add server
	ip link add s0 type veth peer name s1
	ip link set s1 netns server
	ip addr add 10.98.0.1/24 dev s0
	ip link set s0 up
	ip netns exec server ip addr add 10.98.0.2/24 dev s1
	ip netns exec server ip link set s1 up
	ip netns exec server ip link set lo up
	ip netns exec server ip route add default via 10.98.0.1
	client ip route add 10.98.0.0/24 via 10.99.0.1
	sysctl -qw net.ipv4.ip_forward=1
	peer_xdp on
	ip netns exec server "$BIN/synproxy_peer" serve 9090 >/tmp/forward.log 2>&1 &
	local server=$!
	# A wildcard listener on the same port of this host, which the proxy once took for the target.
	"$BIN/synproxy_peer" serve 9090 >/tmp/forward-local.log 2>&1 &
	local local_peer=$!
	xdp attach -B -o "$OBJECT" v0 >/tmp/attach.log 2>&1
	check "a forwarded connection passes the fresh filter" eventually forwarded
	check "the host knows its own addresses" output_has 'any other is forwarded' xdp status
	xdp synproxy port add 9090
	xdp synproxy on >/dev/null
	check "the SYN proxy leaves forwarded connections alone" forwarded
	since 6009 "and still answers for this host" peer_answers http://10.99.0.1:9090/
	xdp synproxy off >/dev/null

	xdp tcpstate budget 0
	xdp tcpstate on >/dev/null
	check "a forwarded connection opens under TCP state" forwarded
	check "and so does one to this host" peer_answers http://10.99.0.1:9090/
	client "$BIN/synproxy_peer" ack random 10.98.0.2 9090 50
	sleep 0.3
	check "forwarded ACKs of no connection drop" [ "$(drops drop_tcp_state)" -ge 50 ]
	client "$BIN/synproxy_peer" ack random 10.99.0.1 9090 50
	sleep 0.3
	# Shortly after a flood the SYN proxy still judges cookies, and takes these first.
	check "and so do those to a listener here" \
		[ $(($(drops drop_tcp_state) + $(drops drop_synproxy))) -ge 100 ]
	xdp tcpstate observe >/dev/null
	client "$BIN/synproxy_peer" ack random 10.98.0.2 9090 50
	sleep 0.3
	check "observing only counts them" observed tcp_state 50
	xdp tcpstate off >/dev/null

	xdp target add 1 10.98.0.2 tcp 9090
	xdp target profile 1 syn_reset on
	xdp synproxy on >/dev/null
	# An address that no cookie has proven yet.
	client ip addr add 10.99.0.4/24 dev v1
	client curl -s -o /dev/null --max-time 3 --interface 10.99.0.4 http://10.98.0.2:9090/
	check "the first connection to a target under flood is reset" [ $? -ne 0 ]
	check "and the next one reaches the server" \
		client curl -s -o /dev/null --max-time 3 --interface 10.99.0.4 http://10.98.0.2:9090/
	client ip addr del 10.99.0.4/24 dev v1
	xdp synproxy off >/dev/null
	xdp target profile 1 syn_reset off
	xdp target deny 1 10.99.0.0/24
	check "a target's own list refuses a source" eval '! forwarded 1'
	check "which this host still serves" peer_answers http://10.99.0.1:9090/
	xdp target profile 1 observe on
	check "an observing target lets it through" forwarded
	check "and counts it" observed target 1
	check "the target has counters of its own" output_has 'profile 1: passed [1-9]' xdp target list
	xdp target del 10.98.0.2

	xdp service port add minecraft 9090
	check "a filter for another protocol keeps HTTP out" eval '! forwarded 1'
	xdp preset protocol observe
	check "the filter works on services too" output_has 'minecraft .*dropped [1-9]' xdp service list
	xdp preset protocol on
	xdp service port del tcp 9090
	check "and lets it in once the port has no service" forwarded

	xdp synproxy port del 9090
	xdp synproxy auto >/dev/null
	kill "$server" "$local_peer"
	wait "$server" "$local_peer" 2>/dev/null
	sysctl -qw net.ipv4.ip_forward=0
	client ip route del 10.98.0.0/24
	ip link del s0
	ip netns del server
	peer_xdp off
}

scenario_quic_rust() {
	check "QUIC IDs survive key rotation and rebinding through XDP" \
		env DITCHDDOS_TEST_PIN_DIR="$PINS" "$BIN/quic_xdp" --ignored --nocapture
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
	ip link add w0 type veth peer name w1
	ip addr add 10.98.0.1/24 dev w0
	ip link set w0 up
	check "the API names an addressed interface without XDP" eventually api_has '"uncovered":\["w0"\]'
	check "XDP on another interface still counts as working" api_has '"enforced":true'
	check "and in the metrics" metrics_has '^ditchddos_xdp_enforced 1$'
	check "L7 logs the uncovered interface" output_has 'interfaces=\["w0"\]' cat /tmp/l7/log
	ip link del w0
	check "the interface leaves the list with its address" eventually api_has '"uncovered":\[\]'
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
	check "the node vouches for the trie hint" eventually output_has 'cidr hint in use' xdp status
	xdp cidr add manual 10.99.0.0/24
	check "a prefix added under a live hint applies at once" unreachable
	xdp cidr del 10.99.0.0/24
	check "and lifts again" reachable
	config_list xdp_geoblock_sets '"XX"'
	push_config
	check "selecting a set blocks in real time" eventually unreachable
	check "the set was switched in whole" output_has 'replaced: true' cat /tmp/l7/log
	check "a reload keeps the trie that L7 switched to" \
		output_has 'v0: reloaded (native)' xdp attach -B -o "$OBJECT" v0
	check "and its set still blocks" unreachable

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

	config_list xdp_geoblock_sets ''
	push_config
	eventually reachable
	push_set asn AS64500.cidr 10.99.0.0/24
	config_list xdp_asn_sets '"as64500"'
	push_config
	check "an ASN set selected in config.json blocks at L3" eventually unreachable
	push_set asn group-pay.cidr 10.99.0.2/32
	config_list xdp_asn_pass_sets '"group:pay"'
	push_config
	check "an ASN pass set keeps its network reachable" eventually reachable
	config_list xdp_asn_pass_sets ''
	push_config
	check "losing the pass set blocks again" eventually unreachable
	config_list xdp_asn_sets ''
	config_list xdp_geoblock_sets '"XX"'
	push_config
	eventually unreachable

	stop_l7
	check "synced sets stay enforced with L7 dead" unreachable
	check "the hint lapses once nothing vouches for it" eventually_slow output_has 'cidr hint idle' xdp status
	check "and the trie alone still enforces the set" unreachable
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
	check "the API reports what each set loaded" \
		xdp_status_has '"sets":\[\{"name":"trusted".*\{"name":"manual"'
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

https() { client curl -sk --max-time 5 --resolve e2e.test:8443:10.99.0.1 "$@"; }
https_status() { [ "$(https -o /dev/null -w '%{http_code} %{http_version}' "${@:2}" https://e2e.test:8443/)" = "$1" ]; }
quic_dropped_more_than() { [ "$(drop_count quic_anomaly)" -gt "$1" ]; }
quic_dropped_exactly() { [ "$(drop_count quic_anomaly)" -eq "$1" ]; }
udp_to_l7() { client bash -c "printf '$1' >/dev/udp/10.99.0.1/8443"; }
parallel_http3() {
	local pids=() ok=0
	for i in $(seq 1 6); do
		https --http3-only -o /dev/null -w '%{http_code}\n' https://e2e.test:8443/ >"/tmp/h3.$i" &
		pids+=($!)
	done
	wait "${pids[@]}"
	for i in $(seq 1 6); do grep -q 200 "/tmp/h3.$i" && ok=$((ok + 1)); done
	[ "$ok" -eq 6 ]
}

scenario_l7_synproxy_and_quic() {
	local failed_before=$failures
	peer_xdp on
	client ip addr add 10.99.0.4/24 dev v1
	# A base of its own: the sets earlier scenarios left in /tmp/l7 would ban this client.
	mkdir -p /tmp/l7q/tls /tmp/l7q/site
	echo hello >/tmp/l7q/site/index.html
	cp "$BIN/e2e.crt" "$BIN/e2e.key" /tmp/l7q/tls/
	cat >/tmp/l7q/config.json <<JSON
{
  "listeners": {
    "http_bind": "0.0.0.0:8080", "https_bind": "0.0.0.0:8443",
    "quic": { "retry_above_handshakes": 1 }
  },
  "cluster": { "api_key": "$API_KEY" },
  "xdp": { "synproxy": { "mode": "on" } },
  "domains": [{
    "domain": "e2e.test",
    "mode": { "type": "static", "root_dir": "/tmp/l7q/site" },
    "tls": { "mode": "custom", "cert_path": "/tmp/l7q/tls/e2e.crt", "key_path": "/tmp/l7q/tls/e2e.key" },
    "optimization": { "cache_enabled": false },
    "waf": { "anti_bot": { "cli_tools_action": "pass" } }
  }]
}
JSON
	NO_COLOR=1 RUST_LOG=warn,ditchddos_l7=info "$BIN/ditchddos" --waf-only --base-dir /tmp/l7q \
		>/tmp/l7q/log 2>&1 &
	node=$!
	eventually api_answers
	check "L7 serves HTTPS" eventually https_status '200 1.1' --http1.1
	since 6009 "L7 switches the SYN proxy on" eventually output_has 'synproxy mode on, active, cookies' \
		xdp synproxy status
	check "it protects the listeners L7 opened" eventually output_has 'synproxy ports 8080 8443$' \
		xdp synproxy status
	check "QUIC is validated on the HTTPS port" output_has 'quic on, ports 8443' xdp status
	check "with a key from L7" output_has 'quic keys set' xdp status

	local ok
	ok=$(synproxy_stat cookie_ok)
	check "HTTPS completes through a cookie" https_status '200 1.1' --http1.1 --interface 10.99.0.4
	since 6009 "TC completed that handshake" stat_at_least cookie_ok $((ok + 1))
	check "HTTP/2 completes on the validated source" https_status '200 2' --http2 --interface 10.99.0.4
	check "HTTP/3 completes with checked connection IDs" https_status '200 3' --http3-only

	local drops
	drops=$(drop_count quic_anomaly)
	udp_to_l7 '\x40\x01\x02\x03\x04\x05\x06\x07\x08garbage-short-header'
	check "a short header with a foreign connection ID is dropped" \
		eventually quic_dropped_more_than "$drops"
	drops=$(drop_count quic_anomaly)
	udp_to_l7 '\xc0\x00\x00\x00\x00\x08\x01\x02\x03\x04\x05\x06\x07\x08'
	check "a Version Negotiation packet sent to the server is dropped" \
		eventually quic_dropped_more_than "$drops"
	check "HTTP/3 still works after the garbage" https_status '200 3' --http3-only

	drops=$(drop_count quic_anomaly)
	check "parallel handshakes past the Retry threshold all complete" parallel_http3
	check "no real QUIC packet was dropped" quic_dropped_exactly "$drops"

	since 6009 "the API reports the SYN proxy" \
		output_has '"synproxy":{"mode":"on","active":true,"kernel_support":true' \
		api "$API/cluster/v1/xdp/status"
	check "the API reports QUIC validation with a key" output_has '"keyed":true' \
		api "$API/cluster/v1/xdp/status"
	check "metrics report the active proxy" metrics_has '^ditchddos_xdp_synproxy_active 1$'
	since 6009 "metrics count completed cookies" \
		metrics_has '^ditchddos_xdp_synproxy_events_total\{event="cookie_ok"\} [1-9]'
	check "metrics report the QUIC key" metrics_has '^ditchddos_xdp_quic_keyed 1$'

	kill -TERM "$node"
	wait "$node" 2>/dev/null
	check "a stopped L7 leaves no QUIC key behind" output_has 'quic keys none' xdp status
	if [ "$failures" -ne "$failed_before" ]; then
		grep -E ' (WARN|ERROR) |^Error|Caused' /tmp/l7q/log | tail -8
		xdp status | grep -E 'whitelisted|drop_[a-z_]+ +[1-9]'
		xdp bans | head -5
		https -v --http1.1 -o /dev/null https://e2e.test:8443/ 2>&1 | grep -E '^[*<] ' | tail -6
	fi
	client ip addr del 10.99.0.4/24 dev v1
	peer_xdp off
}

scenario_xdp_only_feed() {
	xdp attach -B -o "$OBJECT" v0 >/dev/null
	mkdir -p /tmp/l7x/site /tmp/l7x/ipsets/malicious
	echo hello >/tmp/l7x/site/index.html
	echo 10.99.0.2/32 >/tmp/l7x/ipsets/malicious/wide.cidr
	cat >/tmp/l7x/config.json <<JSON
{
  "listeners": { "http_bind": "0.0.0.0:8080", "https_bind": "127.0.0.1:8443" },
  "cluster": { "api_key": "$API_KEY" },
  "xdp": { "preset_malicious": true, "xdp_malicious_sets": ["wide"] },
  "feeds": { "sources": [{
    "name": "wide", "category": "malicious", "url": "https://127.0.0.1:1/wide.txt",
    "schedule": "manual", "layers": ["xdp"]
  }] },
  "domains": [{
    "domain": "e2e.test",
    "mode": { "type": "static", "root_dir": "/tmp/l7x/site" },
    "optimization": { "cache_enabled": false },
    "waf": { "malicious_ipset_action": "drop", "anti_bot": { "cli_tools_action": "pass" } }
  }]
}
JSON
	NO_COLOR=1 RUST_LOG=warn,ditchddos_l7=info "$BIN/ditchddos" --waf-only --base-dir /tmp/l7x \
		>/tmp/l7x/log 2>&1 &
	node=$!
	eventually api_answers
	check "XDP drops a client an XDP-only feed lists" eventually unreachable
	check "L7 then leaves that set to XDP" \
		eventually output_has 'left=\["wide"\] loaded_again=\[\]' cat /tmp/l7x/log
	xdp detach
	check "L7 loads it again once XDP stops enforcing" \
		eventually output_has 'loaded_again=\["wide"\]' cat /tmp/l7x/log
	check "and blocks the listed client itself" eventually status_is 403 /
	xdp attach -B -o "$OBJECT" v0 >/dev/null
	check "attaching hands the set back to XDP" eventually unreachable
	check "and L7 leaves it again" \
		eventually eval '[ "$(grep -c "left=\[\"wide\"\] loaded_again=\[\]" /tmp/l7x/log)" -ge 2 ]'
	stop_l7
}

# bpffs here is mounted 1777, as it is without systemd, so any user can create the pin directory.
scenario_planted_pin_dir() {
	local nobody="setpriv --reuid 65534 --regid 65534 --clear-groups"

	xdp detach >/dev/null 2>&1
	rm -rf "$PINS"
	echo 'ditchddos:x:990:' >/etc/group
	echo victim >/tmp/victim
	chmod 644 /tmp/victim
	$nobody mkdir "$PINS"
	$nobody ln -s /tmp/victim "$PINS/evil"
	$nobody ln -s /tmp/victim "$PINS/link_zz"
	check "attach refuses a pin directory another user created" \
		output_has 'refusing' xdp attach -B -o "$OBJECT" v0
	check "and changes nothing its links point at" [ "$(stat -c %a:%g /tmp/victim)" = 644:0 ]
	rm -rf "$PINS"
	mkdir -m 0700 "$PINS"
	ln -s /tmp/victim "$PINS/evil"
	check "a directory of root's own still attaches" \
		output_has 'v0: attached' xdp attach -B -o "$OBJECT" v0
	check "and the group grant skips its links" [ "$(stat -c %a:%g /tmp/victim)" = 644:0 ]
	check "while the maps are granted" [ "$(stat -c %a:%g "$PINS/xdp_limits")" = 660:990 ]
	rm -f "$PINS/evil" /etc/group
}

serves() { [ "$(client curl -s --max-time 2 "http://10.99.0.1:$1/")" = ok ]; }
refused() { ! serves "$1"; }
fails() { ! "$@"; }
reaches_client() { [ "$(curl -s --max-time 2 "http://10.99.0.2:$1/")" = ok ]; }

# In a namespace of its own, as at boot: the loader runs before the network has any address.
scenario_early_attach() {
	local early="nsenter --net=/run/netns/early $BIN/ditchddos-xdp -d /sys/fs/bpf/early"

	ip netns add early
	ip -n early link set lo up
	check "the filter attaches before the network is up" \
		output_has 'lo: attached' $early attach -m 16 -o "$OBJECT" lo
	check "every address counts as local until one is configured" \
		output_has 'local addresses: not known' $early status
	ip -n early link add x0 type veth peer name x1
	ip -n early addr add 172.30.0.1/16 dev x0
	ip -n early link set x0 up
	$early synproxy on >/dev/null
	check "switching the SYN proxy on reads the addresses again" \
		output_has 'any other is forwarded' $early status
	$early synproxy off >/dev/null
	check "a private network of an unfiltered interface skips lists and bans only" \
		output_has 'trusted: 172.30.0.0/16 (lists and bans only)' $early attach -m 16 -o "$OBJECT" lo
	check "one of a filtered interface is trusted" \
		output_has 'trusted: 172.30.0.0/16$' $early attach -m 16 -o "$OBJECT" x0

	check "a list of every address is refused" \
		output_has 'is every address' $early cidr add geoblock 0.0.0.0/0
	{
		printf '#%4000s\n' ' 10.77.0.0/24'
		printf '10.78.0.0/24\n::/0\n'
	} >/tmp/long.cidr
	check "a long comment is not read as a prefix, nor every address loaded" \
		output_has 'loaded 1 prefixes .*1 invalid' $early cidr load malicious 2 /tmp/long.cidr
	check "service port del takes both protocols" \
		eval "$early service port add minecraft 9090 && $early service port del tcp_udp 9090 &&
			! $early firewall status | grep -q 9090"
	$early detach >/dev/null
	rm -rf /sys/fs/bpf/early /tmp/long.cidr
	ip netns del early
}

scenario_firewall() {
	xdp attach -B -o "$OBJECT" v0 >/dev/null 2>&1
	"$BIN/synproxy_peer" serve 2222 >/dev/null 2>&1 &
	local ssh=$!
	"$BIN/synproxy_peer" serve 9000 >/dev/null 2>&1 &
	local other=$!
	client "$BIN/synproxy_peer" serve 7000 >/dev/null 2>&1 &
	local outside=$!
	sleep 0.5
	check "attach finds the TC programs to record flows" output_has 'replies by recorded flows' \
		xdp firewall status
	xdp firewall mode allow_selected >/dev/null
	check "allow_selected waits for an SSH port" output_has 'pending (no SSH port configured)' \
		xdp firewall status
	check "and filters nothing meanwhile" serves 9000
	check "an SSH port nobody listens on is refused" fails xdp firewall ssh 2223
	DITCHDDOS_FIREWALL_CONFIRM_SECS=600 xdp firewall ssh 2222 >/tmp/fw.log 2>&1
	check "a listening SSH port enforces the firewall" output_has 'enforced, ssh port 2222' \
		xdp firewall status
	check "and asks for a confirmation" output_has 'confirm within 600 s' cat /tmp/fw.log
	check "the SSH port stays open" serves 2222
	check "a port without a rule is closed" refused 9000
	check "the drops count under the firewall" output_has 'drop_firewall *[1-9]' xdp status
	check "ping still passes under icmp allow" reachable
	check "replies to the host's own connections pass" reaches_client 7000
	xdp firewall confirm >/dev/null
	check "a confirmed change has nothing waiting" fails output_has 'waits for' xdp firewall status
	xdp firewall allow tcp 9000 >/dev/null
	check "an allow rule opens its port" serves 9000
	xdp firewall confirm >/dev/null

	DITCHDDOS_FIREWALL_CONFIRM_SECS=3 xdp firewall icmp deny >/dev/null
	check "icmp deny drops echo requests" unreachable
	sleep 4
	check "an unconfirmed change is rolled back" eventually reachable
	check "and leaves the rules that were confirmed" serves 9000

	xdp firewall mode no_block >/dev/null
	check "no_block passes everything again" serves 9000

	xdp ban 10.99.0.2 >/dev/null
	xdp capture -s 2 -w /tmp/capture.pcap 2>/tmp/capture.log &
	local capture=$!
	sleep 0.3
	client ping -c 3 -i 0.2 -W 1 -q 10.99.0.1 >/dev/null 2>&1
	wait "$capture"
	check "the CLI captures dropped packets" output_has 'captured [1-9]' cat /tmp/capture.log
	check "into a pcap file" test "$(stat -c %s /tmp/capture.pcap)" -gt 100
	xdp unban 10.99.0.2 >/dev/null
	kill "$ssh" "$other" "$outside" 2>/dev/null
	wait "$ssh" "$other" "$outside" 2>/dev/null
	xdp firewall del tcp 9000 >/dev/null
	rm -rf /run/ditchddos-xdp
}

# An upgrade attaches over the pins a previous release created, with their bans in them. Runs when
# vm-test.sh was given PREVIOUS_L3 (a build of the previous release's ditchddos-l3).
scenario_upgrade() {
	local previous=$BIN/previous

	[ -x "$previous/ditchddos-xdp" ] || return 0
	xdp detach >/dev/null 2>&1
	rm -rf "$PINS"
	check "the previous release attaches" \
		output_has 'v0: attached' "$previous/ditchddos-xdp" attach -B -o "$previous/ditchddos_kern.o" v0
	"$previous/ditchddos-xdp" ban 10.99.0.2 >/dev/null
	"$previous/ditchddos-xdp" detach >/dev/null 2>&1
	check "this release attaches over its pins" output_has 'v0: attached' xdp attach -B -o "$OBJECT" v0
	check "and keeps the bans it wrote" output_has '10.99.0.2' xdp bans
	check "which are still enforced" unreachable
	xdp unban 10.99.0.2 >/dev/null
	check "and can be lifted" reachable
	xdp detach >/dev/null 2>&1
	rm -rf "$PINS"
}

em_status() {
	client curl -s -o /dev/null -w '%{http_code}' --max-time 2 -H 'Host: e2e.test' \
		http://10.99.0.1:8082/
}
em_status_is() { [ "$(em_status)" = "$1" ]; }

# The console switch, as root on a real kernel. The guest has no systemd, so it goes the way that
# does not need it: the loader's detach, then the pins, then L7 through the marker.
scenario_emergency() {
	local base=/tmp/em switch=/tmp/em/ditchddos-emergency broken=/tmp/em/emergency-no-loader node
	mkdir -p "$base/site"
	echo hello >"$base/site/index.html"
	sed -e "s|@BINDIR@|$BIN|g" -e "s|@CONFDIR@|$base|g" "$BIN/ditchddos-emergency" >"$switch"
	sed -e "s|@BINDIR@|/nonexistent|g" -e "s|@CONFDIR@|$base|g" "$BIN/ditchddos-emergency" >"$broken"
	chmod +x "$switch" "$broken"
	cat >"$base/config.json" <<JSON
{
  "listeners": { "http_bind": "0.0.0.0:8082", "https_bind": "127.0.0.1:8444" },
  "domains": [{
    "domain": "e2e.test",
    "mode": { "type": "static", "root_dir": "$base/site" },
    "optimization": { "cache_enabled": false },
    "waf": { "ip_blacklist": ["10.99.0.0/24"], "anti_bot": { "cli_tools_action": "pass" } }
  }]
}
JSON
	xdp attach -B -o "$OBJECT" v0 >/dev/null
	NO_COLOR=1 RUST_LOG=warn,ditchddos_l7=info "$BIN/ditchddos" --waf-only --base-dir "$base" \
		>"$base/log" 2>&1 &
	node=$!
	check "L7 refuses the blacklisted client" eventually em_status_is 403
	xdp ban 10.99.0.2 >/dev/null
	check "XDP drops the banned client" unreachable

	"$switch" off >"$base/off.log" 2>&1
	check "off finds no filtered interface afterwards" \
		output_has 'XDP: no interface is filtered' cat "$base/off.log"
	check "off detaches XDP" reachable
	check "status sees no program on v0" output_has 'XDP attached on: none' "$switch" status
	check "off makes L7 serve the blacklisted client" eventually em_status_is 200
	check "status reports the bypass" output_has 'Emergency bypass: ON' "$switch" status
	check "L7 logs the bypass" output_has 'Emergency bypass is on' cat "$base/log"

	"$switch" on >"$base/on.log" 2>&1
	check "on ends the L7 bypass" eventually em_status_is 403
	check "status reports it off" output_has 'Emergency bypass: off' "$switch" status
	xdp attach -B -o "$OBJECT" v0 >/dev/null
	check "XDP drops again with the ban it kept" unreachable

	"$broken" off >"$base/off-broken.log" 2>&1
	check "off detaches through the pins without the loader" reachable
	check "and says what it removed" output_has 'removed link_v0' cat "$base/off-broken.log"
	"$broken" on >/dev/null 2>&1

	kill -9 "$node"
	wait "$node" 2>/dev/null
	xdp unban 10.99.0.2 >/dev/null
	xdp detach >/dev/null 2>&1
}

# A VPS NIC: virtio_net on QEMU's user network, isolated with restrict=on. The first device has
# QEMU's defaults; the second cannot have its offloads switched off by the guest, as some hosts set.
scenario_virtio() {
	local devices=() dev module
	# In dependency order, three times over for whatever an earlier pass could not load yet.
	for _ in 1 2 3; do
		for module in virtio virtio_ring virtio_pci_legacy_dev virtio_pci_modern_dev virtio_pci \
			failover net_failover virtio_net; do
			[ -e "$BIN/$module.ko" ] && insmod "$BIN/$module.ko" 2>/dev/null
		done
	done
	for _ in $(seq 1 30); do
		devices=()
		for dev in /sys/class/net/*; do
			[ "$(basename "$(readlink -f "$dev/device/driver" 2>/dev/null)")" = virtio_net ] &&
				devices+=("$(basename "$dev")")
		done
		[ "${#devices[@]}" -ge 2 ] && break
		sleep 0.1
	done
	if [ "${#devices[@]}" -eq 0 ]; then
		echo "skip virtio (no virtio_net driver in this kernel)"
		return 0
	fi
	check "two virtio_net devices appear" test "${#devices[@]}" -ge 2
	for dev in "${devices[@]}"; do
		ip link set "$dev" up
		xdp attach -B -o "$OBJECT" "$dev" >"/tmp/virtio-$dev.log" 2>&1
		echo "     $dev: $(head -n 3 "/tmp/virtio-$dev.log" | tr '\n' ' ')"
		check "$dev (virtio_net) takes the filter" output_has "$dev: attached" cat "/tmp/virtio-$dev.log"
		xdp detach "$dev" >/dev/null 2>&1
	done
	[ "${#devices[@]}" -ge 1 ] || return 0
	dev=${devices[0]}
	check "$dev with QEMU's defaults runs it natively" \
		output_has "$dev: attached (native)" cat "/tmp/virtio-$dev.log"
	# virtio_net refuses native XDP above the MTU it can run it at, as it does with host offloads.
	ip link set "$dev" mtu 9000
	xdp attach -B -o "$OBJECT" "$dev" >"/tmp/virtio-$dev-mtu.log" 2>&1
	check "a refused native attach falls back to generic mode" \
		output_has "$dev: attached (generic)" cat "/tmp/virtio-$dev-mtu.log"
	check "and says why" output_has "refused native XDP" cat "/tmp/virtio-$dev-mtu.log"
	check "the kernel runs it there" output_has 'prog/xdp' ip -d link show dev "$dev"
	xdp attach -B -o "$OBJECT" "$dev" >"/tmp/virtio-$dev-reload.log" 2>&1
	check "a reload swaps the generic program in place" \
		output_has "$dev: reloaded (generic)" cat "/tmp/virtio-$dev-reload.log"
	xdp detach "$dev" >/dev/null 2>&1
	check "detach removes it" fails output_has 'prog/xdp' ip -d link show dev "$dev"
	ip link set "$dev" mtu 1500
}

# A node with a large list in XDP and advanced expression rules, as a production node had when
# its start stalled before the listeners: the first XDP sync must not hold them back, and must end.
# More IPv6 prefixes than one batch read returns, since a batch cursor too small for an IPv6 trie
# key once restarted the walk forever.
large_list() {
	awk -v n="$1" 'BEGIN { for (i = 0; i < n; i++)
		printf "30.%d.%d.%d/32\n", int(i / 65536) % 256, int(i / 256) % 256, i % 256
		for (i = 0; i < 10000; i++) printf "2001:db8:%x:%x::/64\n", int(i / 256), i % 256 }'
}

scenario_large_startup() {
	local dir=/tmp/l7b prefixes=${LARGE_PREFIXES:-1500000}
	xdp attach -B -o "$OBJECT" v0 >/dev/null
	mkdir -p "$dir/site" "$dir/ipsets/malicious"
	echo hello >"$dir/site/index.html"
	large_list "$prefixes" >"$dir/ipsets/malicious/big.cidr"
	cat >"$dir/config.json" <<JSON
{
  "listeners": { "http_bind": "0.0.0.0:8080", "https_bind": "127.0.0.1:8443" },
  "cluster": { "api_key": "$API_KEY" },
  "xdp": { "preset_malicious": true, "xdp_malicious_sets": ["big"] },
  "domains": [{
    "domain": "e2e.test",
    "mode": { "type": "static", "root_dir": "$dir/site" },
    "optimization": { "cache_enabled": false },
    "waf": {
      "mode": "advanced",
      "anti_bot": { "cli_tools_action": "pass" },
      "expression_rules": [
        { "name": "monitors", "when": { "type": "match", "field": "agent_set", "op": "eq", "value": "uptime_monitor" }, "then": "pass" },
        { "name": "countries", "when": { "type": "match", "field": "country", "op": "not_in", "values": ["PL", "CH"] }, "then": "challenge" },
        { "name": "bots", "when": { "type": "match", "field": "agent_set", "op": "in", "values": ["search_crawler", "seo", "ai_crawler", "malicious", "other_bot"] }, "then": "block" }
      ]
    }
  }]
}
JSON
	large_start() {
		local label=$1 started ready synced
		started=$(date +%s)
		NO_COLOR=1 RUST_LOG=warn,ditchddos_l7=info "$BIN/ditchddos" --waf-only --base-dir "$dir" \
			>"$dir/log-$label" 2>&1 &
		node=$!
		for _ in $(seq 1 3000); do api_answers && break; sleep 0.1; done
		ready=$(($(date +%s) - started))
		for _ in $(seq 1 900); do grep -q 'Synced the XDP sets' "$dir/log-$label" && break; sleep 0.1; done
		synced=$(($(date +%s) - started))
		echo "large_startup $label: answers after ${ready}s, XDP synced after ${synced}s"
		check "$label: L7 answers within 20 s" [ "$ready" -le 20 ]
		check "$label: the first XDP sync ends" output_has 'Synced the XDP sets' cat "$dir/log-$label"
		grep -E 'WARN|ERROR|Synced' "$dir/log-$label" | cut -c1-300 | head -8
		stop_l7
	}
	large_start listed
	large_start unchanged
	rm "$dir/ipsets/malicious/big.cidr"
	large_start removed
	large_list "$prefixes" >"$dir/ipsets/malicious/big.cidr"
	xdp detach
	large_start detached
}

only=$(sed -n 's/.*ditchddos\.only=\([^ ]*\).*/\1/p' /proc/cmdline)
run() {
	case ",${only:-all}," in
	*,all,* | *,"$1",*) "scenario_$1" ;;
	esac
}

setup_network
run upgrade
run datapath
run standalone
run firewall
run rust_maps
run synproxy
run forward
run quic_rust
run l7
run set_sync
run presets_from_l7
run manual_bans
run l7_synproxy_and_quic
run xdp_only_feed
run planted_pin_dir
run early_attach
run emergency
run virtio
run large_startup

echo "failures: $failures"
[ "$failures" -eq 0 ]
