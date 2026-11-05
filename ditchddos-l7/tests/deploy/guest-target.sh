#!/usr/bin/bash
# The protected host of load-test.sh: installed with `make install`, XDP on the link to the attacker,
# then one sample of counters per second on the console until the host stops the guest.
set -u

SRC=/opt/ditchddos/src
BASE=/etc/ditchddos

nic=$(for dev in /sys/class/net/*; do [ -e "$dev/device" ] && basename "$dev"; done | head -n 1)
ip addr add 192.0.2.1/24 dev "$nic"
ip link set "$nic" up
ip route add 198.18.0.0/15 via 192.0.2.2
# Replies to spoofed sources leave as they would on a real uplink, but to a MAC no guest has, so the
# attacker's NIC drops them instead of drowning the probe in backscatter.
ip neigh add 192.0.2.254 lladdr 52:54:00:00:00:99 dev "$nic" nud permanent
ip route add default via 192.0.2.254

make -s -C "$SRC/ditchddos-l3" install >/dev/null
make -s -C "$SRC/ditchddos-l7" install >/dev/null
systemctl enable --now "ditchddos-xdp@$nic" 2>/dev/null

mkdir -p /srv/site "$BASE/certs/custom"
head -c 2048 /dev/urandom | base64 -w 100 >/srv/site/index.html
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 30 -subj /CN=e2e.test \
	-addext 'subjectAltName=DNS:e2e.test,DNS:bench.test' -keyout "$BASE/certs/custom/site.key" \
	-out "$BASE/certs/custom/site.pem" 2>/dev/null
chown -R ditchddos:ditchddos "$BASE/certs"
install -m 600 /dev/null /run/admin-password
echo 'load-test-admin-password' >/run/admin-password
ditchddos setup --non-interactive --role all --panel-host 192.0.2.1 --panel-tls self-signed \
	--admin-user admin --admin-password-file /run/admin-password --domain e2e.test \
	--static-root /srv/site --domain-cert "$BASE/certs/custom/site.pem" \
	--domain-key "$BASE/certs/custom/site.key" >/dev/null 2>&1

# `e2e.test` keeps the defaults but lets CLI tools through, since the generator is one;
# `bench.test` measures capacity with every limit off.
python3 - <<'PY'
import copy, json
path = "/etc/ditchddos/config.json"
config = json.load(open(path))
protected = config["domains"][0]
protected.setdefault("optimization", {})["cache_enabled"] = True
protected.setdefault("waf", {}).setdefault("anti_bot", {})["cli_tools_action"] = "pass"
bench = copy.deepcopy(protected)
bench["domain"] = "bench.test"
waf = bench.setdefault("waf", {})
waf["rate_limit"] = {"enabled": False}
waf["anti_bot"] = {key: "pass" for key in (
    "crawlers_action", "scanners_action", "seo_action", "ai_scrapers_action",
    "cli_tools_action", "ja4_mismatch_action")}
config["domains"].append(bench)
config["listeners"]["max_connections_per_ip"] = 4096
with open(path, "w") as out:
    json.dump(config, out, indent=2)
PY
systemctl start ditchddos
for _ in $(seq 1 100); do
	curl -s -o /dev/null --max-time 1 -H 'Host: bench.test' http://192.0.2.1/ && break
	sleep 0.2
done
echo "TARGET ready on $nic: $(ditchddos-xdp status | grep '^attached')"

drops() { ditchddos-xdp status | awk '/^packets drop_/ { sum += $3 } END { print sum + 0 }'; }
while true; do
	pid=$(systemctl show -p MainPID --value ditchddos)
	read -r _ user nice system idle iowait irq softirq steal _ </proc/stat
	read -r -a stat <"/proc/$pid/stat"
	rss=$(awk '/^VmRSS/ { print $2 }' "/proc/$pid/status")
	bans=$(curl -s --max-time 1 http://127.0.0.1:9100/metrics |
		awk '/^ditchddos_bans_active/ { sum += $2 } END { print sum + 0 }')
	echo "SAMPLE t=$(date +%s.%N) rx=$(cat "/sys/class/net/$nic/statistics/rx_packets")" \
		"drops=$(drops) busy=$((user + nice + system + irq + softirq + steal))" \
		"total=$((user + nice + system + idle + iowait + irq + softirq + steal))" \
		"softirq=$softirq l7=$((stat[13] + stat[14])) rss_kb=$rss bans=$bans"
	sleep 1
done
