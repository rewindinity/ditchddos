#!/usr/bin/bash
# Protected host of stress-test.sh. Installed with `make install`, XDP on the link to the
# attacker, one SAMPLE line per second until the attacker asks for the final report.
set -u

SRC=/opt/ditchddos/src
BASE=/etc/ditchddos
TEST=/opt/ditchddos/test

nic=$(for dev in /sys/class/net/*; do [ -e "$dev/device" ] && basename "$dev"; done | head -n 1)
echo "$nic" >/run/nic
ip addr add 192.0.2.1/24 dev "$nic"
ip link set "$nic" up
ip link set lo up
ip route add 198.18.0.0/15 via 192.0.2.2
ip neigh add 192.0.2.254 lladdr 52:54:00:00:00:99 dev "$nic" nud permanent
ip route add default via 192.0.2.254
sysctl -qw net.core.somaxconn=8192 net.ipv4.tcp_max_syn_backlog=8192

make -s -C "$SRC/ditchddos-l3" install >/dev/null
make -s -C "$SRC/ditchddos-l7" PROFILE=release install >/dev/null
systemctl enable --now "ditchddos-xdp@$nic" 2>/dev/null

mkdir -p /srv/site /srv/ua /srv/probe "$BASE/certs/custom"
head -c 2048 /dev/urandom | base64 -w 100 >/srv/site/index.html
head -c 2048 /dev/urandom | base64 -w 100 >/srv/site/asset.css
head -c 8388608 /dev/urandom >/srv/site/big.bin
echo '<!doctype html><title>ua</title><p>clearance-ok</p>' >/srv/ua/index.html
echo '<!doctype html><title>probe</title><p>probe</p>' >/srv/probe/index.html
setsid python3 "$TEST/stress-origin.py" 127.0.0.1 8081 /run/origin.count </dev/null >/dev/null 2>&1 &
echo $! >/run/origin.pid
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 30 -subj /CN=e2e.test \
	-addext 'subjectAltName=DNS:e2e.test,DNS:bench.test,DNS:cache.test,DNS:ua.test,DNS:shop.test,DNS:probe.test' \
	-keyout "$BASE/certs/custom/site.key" -out "$BASE/certs/custom/site.pem" 2>/dev/null
chown -R ditchddos:ditchddos "$BASE/certs"
install -m 600 /dev/null /run/admin-password
echo 'load-test-admin-password' >/run/admin-password
ditchddos setup --non-interactive --role all --panel-host 192.0.2.1 --panel-tls self-signed \
	--admin-user admin --admin-password-file /run/admin-password --domain e2e.test \
	--static-root /srv/site --domain-cert "$BASE/certs/custom/site.pem" \
	--domain-key "$BASE/certs/custom/site.key" >/dev/null 2>&1 || echo "NOTE setup failed"

# e2e.test: defaults with CLI tools let through. probe.test: the same, used only by the probes, so
# that no attack changes its own domain's state. bench.test: every limit off. cache.test: a cache
# rule in front of the counted origin. ua.test: switched to Under Attack by the attacker.
# shop.test: a proxied site left entirely at the defaults, the botnet's target.
python3 - <<'PY'
import copy, json
path = "/etc/ditchddos/config.json"
config = json.load(open(path))
protected = config["domains"][0]
protected.setdefault("optimization", {})["cache_enabled"] = True
shop = copy.deepcopy(protected)
protected.setdefault("waf", {}).setdefault("anti_bot", {})["cli_tools_action"] = "pass"
probe = copy.deepcopy(protected)
probe["domain"] = "probe.test"
probe["mode"] = {"type": "static", "root_dir": "/srv/probe"}
config["domains"].append(probe)
bench = copy.deepcopy(protected)
bench["domain"] = "bench.test"
waf = bench.setdefault("waf", {})
waf["rate_limit"] = {"enabled": False}
waf["anti_bot"] = {key: "pass" for key in (
    "crawlers_action", "scanners_action", "seo_action", "ai_scrapers_action",
    "cli_tools_action", "ja4_mismatch_action")}
waf["under_attack"] = {"auto": False}
config["domains"].append(bench)
cached = copy.deepcopy(bench)
cached["domain"] = "cache.test"
cached["mode"] = {"type": "proxy", "backend_url": "http://127.0.0.1:8081"}
cached["optimization"] = {"cache_enabled": True, "gzip_enabled": False, "cache": {"rules": [
    {"id": "asset", "when": {"extensions": [".css"]}, "action": "cache",
     "edge_ttl": {"mode": "override", "secs": 300}}]}}
config["domains"].append(cached)
attacked = copy.deepcopy(protected)
attacked["domain"] = "ua.test"
attacked["mode"] = {"type": "static", "root_dir": "/srv/ua"}
config["domains"].append(attacked)
shop["domain"] = "shop.test"
shop["mode"] = {"type": "proxy", "backend_url": "http://127.0.0.1:8081"}
config["domains"].append(shop)
config["allow_private_outbound"] = True
config.setdefault("notifications", {})["ntfy"] = [{
    "name": "stress", "server_url": "http://192.0.2.2:8001", "topic": "ditch"}]
with open(path, "w") as out:
    json.dump(config, out, indent=2)
PY
# Unknown keys fail it too, which is how a misplaced setting once skewed two phases.
if ditchddos --base-dir "$BASE" check-config >/run/check.log 2>&1; then
	echo "FINAL check_config=ok $(grep -o 'open connections in all: [0-9]*' /run/check.log)"
else
	echo "FINAL check_config=failed $(tr '\n' ' ' </run/check.log | head -c 600)"
fi
systemctl start ditchddos
for _ in $(seq 1 100); do
	curl -s -o /dev/null --max-time 1 -H 'Host: bench.test' http://192.0.2.1/ && break
	sleep 0.2
done
echo "TARGET ready on $nic: $(ditchddos-xdp status | grep '^attached')"
setsid python3 "$TEST/stress-control.py" 192.0.2.1 7999 </dev/null >/dev/null 2>&1 &
journalctl -u ditchddos -f -o short-unix -p warning >/run/journal-warn.log 2>&1 &
journalctl -f -k -o short-unix >/run/kernel.log 2>&1 &

counters() {
	ditchddos-xdp status | awk '
		/^packets drop_/ { drops += $3 }
		/^packets pass/ { passes += $3 }
		$1 == "synproxy" && $2 == "synack_sent" { synacks = $3 }
		END { printf "drops=%d passes=%d synacks=%d", drops, passes, synacks }'
}
metrics() {
	curl -s --max-time 1 http://127.0.0.1:9100/metrics | awk '
		/^ditchddos_bans_active/ { bans += $2 }
		/^ditchddos_active_connections/ { conns += $2 }
		/^ditchddos_requests_total/ { reqs += $2 }
		/^ditchddos_under_attack\{/ { ua += $2 }
		/^ditchddos_under_attack\{domain="shop.test"/ { ua_shop += $2 }
		/^ditchddos_client_tables_full_total/ { full += $2 }
		/^ditchddos_cache_collapsed_waiters_total/ { collapsed += $2 }
		END { printf "bans=%d conns=%d reqs=%d ua=%d ua_shop=%d tables_full=%d collapsed=%d", bans, conns, reqs, ua, ua_shop, full, collapsed }'
}
while [ ! -e /run/done ]; do
	pid=$(systemctl show -p MainPID --value ditchddos)
	read -r _ user nice system idle iowait irq softirq steal _ </proc/stat
	l7=0 rss=0 fds=0 threads=0
	if [ "$pid" != 0 ] && read -r -a stat <"/proc/$pid/stat" 2>/dev/null; then
		l7=$((stat[13] + stat[14]))
		rss=$(awk '/^VmRSS/ { print $2 }' "/proc/$pid/status")
		threads=$(awk '/^Threads/ { print $2 }' "/proc/$pid/status")
		fds=$(ls "/proc/$pid/fd" | wc -l)
	fi
	tcp=$(awk '/^TCP:/ { print $3 "/" $5 }' /proc/net/sockstat)
	echo "SAMPLE t=$(date +%s.%N) rx=$(cat "/sys/class/net/$nic/statistics/rx_packets")" \
		"$(counters) busy=$((user + nice + system + irq + softirq + steal))" \
		"total=$((user + nice + system + idle + iowait + irq + softirq + steal))" \
		"softirq=$softirq l7=$l7 rss_kb=$rss fds=$fds threads=$threads tcp=$tcp $(metrics)" \
		"origin=$(cat /run/origin.count 2>/dev/null || echo 0) pid=$pid" \
		"memavail_kb=$(awk '/^MemAvailable/ { print $2 }' /proc/meminfo)"
	sleep 1
done

echo "FINAL restarts=$(systemctl show -p NRestarts --value ditchddos)" \
	"active=$(systemctl is-active ditchddos) xdp=$(systemctl is-active "ditchddos-xdp@$nic")"
echo "FINAL journal_warn_lines=$(wc -l </run/journal-warn.log)"
journalctl -u ditchddos -o cat --no-pager | grep -ciE 'panick|panic' | sed 's/^/FINAL panics=/'
journalctl -u ditchddos -o cat --no-pager -p warning | sed -E 's/[0-9]+(\.[0-9]+)*/N/g' |
	sort | uniq -c | sort -rn | head -n 40 | sed 's/^/JOURNAL_TOP /'
grep -iE 'oom|killed process|BUG|WARNING|soft lockup|hung' /run/kernel.log | head -n 20 | sed 's/^/KERNEL /'
journalctl -u ditchddos -o cat --no-pager | grep -iE 'attack|under attack|incident' | tail -n 30 |
	sed 's/^/JOURNAL_ATTACK /'
ls -la "$BASE/state/reports" 2>/dev/null | sed 's/^/REPORTS /'
curl -s --max-time 2 http://127.0.0.1:9100/metrics | grep -vE '^#' |
	grep -E 'under_attack|bans_active|client_tables|backend_errors|telemetry_events_dropped|cache_(hits|misses|collapsed)|xdp_dropped' |
	sed 's/^/METRIC /'
ditchddos-xdp status | sed 's/^/XDPSTATUS /'
echo "FINAL done"
