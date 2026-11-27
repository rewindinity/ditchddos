#!/usr/bin/bash
# Runs as root under systemd in the guest that vm-systemd.sh boots.
set -u

SRC=/opt/ditchddos/src
BASE=/etc/ditchddos
PINS=/sys/fs/bpf/ditchddos
# Addresses outside local space, which `attach` whitelists.
SERVER=198.51.100.1
CLIENT=198.51.100.2
failures=0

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
	"$@" 2>&1 | grep -Eq -- "$needle"
}

eventually() {
	for _ in $(seq 1 100); do
		"$@" && return 0
		sleep 0.2
	done
	return 1
}

client() { ip netns exec client "$@"; }
journal_has() { journalctl -b -u "$1" --no-pager -o cat | grep -Eq -- "$2"; }
main_pid() { systemctl show -p MainPID --value ditchddos; }
owned_by() { [ "$(stat -c '%U:%G:%a' "$2")" = "$1" ]; }
active() { systemctl is-active -q "$1"; }
inactive() { ! systemctl is-active -q "$1"; }
http_status() {
	client curl -s -o /dev/null -w '%{http_code}' --max-time 2 -H 'Host: e2e.test' "http://$SERVER$1"
}
status_is() { [ "$(http_status "$2")" = "$1" ]; }
times_out() { ! client curl -s -o /dev/null --max-time 2 -H 'Host: e2e.test' "http://$SERVER/"; }
metrics_has() { curl -s --max-time 2 http://127.0.0.1:9100/metrics | grep -Eq "$1"; }
answers_tls() {
	[ "$(curl -sk -o /dev/null -w '%{http_code}' --max-time 2 "$1")" != 000 ]
}

uplink=$(for dev in /sys/class/net/*; do [ -e "$dev/device" ] && basename "$dev"; done | head -n 1)
echo "uplink: $uplink"

ip link add v0 type veth peer name v1
ip netns add client
ip link set v1 netns client
ip addr add "$SERVER/24" dev v0
ip link set v0 up
client ip addr add "$CLIENT/24" dev v1
client ip link set v1 up
client ip link set lo up

check "L3 installs with make install" make -s -C "$SRC/ditchddos-l3" install
check "L7 installs with make install" make -s -C "$SRC/ditchddos-l7" PROFILE=release install
check "the service account exists" getent passwd ditchddos
check "the base directory belongs to it" owned_by ditchddos:ditchddos:750 "$BASE"
check "the BPF object stays outside the writable base directory" \
	owned_by root:root:644 /usr/local/lib/ditchddos/ditchddos_kern.o
check "the units pass systemd-analyze verify" \
	systemd-analyze verify ditchddos.service "ditchddos-xdp@$uplink.service"

check "the template attaches to the uplink by name" systemctl enable --now "ditchddos-xdp@$uplink"
check "a second instance attaches to another interface" systemctl enable --now ditchddos-xdp@v0
check "status lists both interfaces" \
	output_has "attached: v0" ditchddos-xdp status
check "status lists the uplink" output_has "attached: $uplink" ditchddos-xdp status
check "the pin directory opens to the group" owned_by root:ditchddos:750 "$PINS"
check "map pins open to the group" owned_by root:ditchddos:660 "$PINS/xdp_banlist_v4"
# A link fd can detach the program, so its pin stays root's alone (L3-7).
link_pin_is_root_only() { [ "$(stat -c '%U:%a' "$1")" = "root:600" ]; }
check "link pins stay root's alone" link_pin_is_root_only "$PINS/link_v0"
check "the bpffs root becomes searchable" output_has '^1701$' stat -c '%a' /sys/fs/bpf
# Wanted, not required: L7 also starts, and serves, when a filter cannot attach.
check "enabling makes L7 want each instance" \
	output_has "ditchddos-xdp@v0.service" systemctl show -p Wants --value ditchddos
check "and no longer require it" \
	bash -c "! systemctl show -p Requires --value ditchddos | grep -q ditchddos-xdp"
check "and start after it" output_has "ditchddos-xdp@$uplink.service" \
	systemctl show -p After --value ditchddos

systemctl start ditchddos
check "a first start under systemd waits in the browser setup" eventually test -s "$BASE/setup-token"
check "the setup token is private to the account" owned_by ditchddos:ditchddos:600 "$BASE/setup-token"
check "the journal shows the setup URL" journal_has ditchddos 'Setup is waiting in the browser'
check "the setup answers over TLS on 8998" eventually answers_tls https://127.0.0.1:8998/
systemctl stop ditchddos

mkdir -p /srv/e2e "$BASE/certs/custom"
echo hello >/srv/e2e/index.html
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 30 -subj /CN=e2e.test \
	-addext subjectAltName=DNS:e2e.test -keyout "$BASE/certs/custom/e2e.key" \
	-out "$BASE/certs/custom/e2e.pem" 2>/dev/null
chown -R ditchddos:ditchddos "$BASE/certs"
install -m 600 /dev/null /run/admin-password
echo 'first-password-for-e2e' >/run/admin-password

check "root runs the unattended setup" ditchddos setup --non-interactive --role all \
	--panel-host "$SERVER" --panel-tls self-signed --admin-user admin \
	--admin-password-file /run/admin-password --domain e2e.test --static-root /srv/e2e \
	--domain-cert "$BASE/certs/custom/e2e.pem" --domain-key "$BASE/certs/custom/e2e.key"
check "the configuration it wrote belongs to the service account" \
	owned_by ditchddos:ditchddos:600 "$BASE/config.json"
check "nothing it created belongs to root" test -z "$(find "$BASE" -user root)"

python3 - <<'PY'
import json
path = "/etc/ditchddos/config.json"
config = json.load(open(path))
config["xdp"]["preset_geoblock"] = True
config["domains"][0].setdefault("waf", {}).setdefault("anti_bot", {})["cli_tools_action"] = "pass"
with open(path, "w") as out:
    json.dump(config, out, indent=2)
PY

check "the service starts" systemctl start ditchddos
check "it serves HTTP on port 80" eventually status_is 200 /
check "it serves HTTPS on port 443" eventually output_has '^200$' client curl -s -o /dev/null \
	-w '%{http_code}' --max-time 2 --cacert "$BASE/certs/custom/e2e.pem" \
	--resolve "e2e.test:443:$SERVER" https://e2e.test/
check "the panel answers on 8998" answers_tls "https://$SERVER:8998/"
pid=$(main_pid)
check "it runs as the service account" output_has '^ditchddos$' ps -o user= -p "$pid"
check "it holds CAP_NET_BIND_SERVICE and CAP_BPF and nothing else" \
	output_has '^CapEff:[[:space:]]+0000008000000400$' cat "/proc/$pid/status"
check "it cannot gain privileges" output_has '^NoNewPrivs:[[:space:]]+1$' cat "/proc/$pid/status"
check "it opened the pinned maps" journal_has ditchddos 'Opened the pinned eBPF maps'
check "it drives the presets as the service account" \
	eventually output_has 'preset geoblock +on' ditchddos-xdp status
check "metrics report enforcement" eventually metrics_has '^ditchddos_xdp_enforced 1$'
check "a full-drop rule answers 403" status_is 403 /.env
check "the WAF ban it writes drops the client at L3" eventually times_out
check "the ban carries the L7 flag" output_has "$CLIENT" ditchddos-xdp bans
ditchddos-xdp flush ditchddos >/dev/null
check "flushing from the CLI lets the client back" eventually status_is 200 /

systemctl reload ditchddos
check "systemctl reload rereads the configuration" \
	eventually journal_has ditchddos 'Reloaded the configuration on SIGHUP'
check "reloading keeps the process" test "$(main_pid)" = "$pid"
systemctl reload ditchddos-xdp@v0
check "reloading an XDP instance swaps the program in place" \
	journal_has ditchddos-xdp@v0 'v0: reloaded'
check "it leaves L7 running" test "$(main_pid)" = "$pid"
check "L7 still enforces after the swap" metrics_has '^ditchddos_xdp_enforced 1$'

echo 'second-password-for-e2e' >/run/admin-password
check "root resets the admin password" \
	ditchddos admin reset-password --password-file /run/admin-password
check "the configuration still belongs to the service account" \
	owned_by ditchddos:ditchddos:600 "$BASE/config.json"
systemctl reload ditchddos
check "the service reloads the reset configuration" eventually test \
	"$(journalctl -b -u ditchddos --no-pager -o cat | grep -c 'Reloaded the configuration on SIGHUP')" -ge 2
check "no reload failed" bash -c "! journalctl -b -u ditchddos --no-pager -o cat | grep -q 'reload failed'"

systemctl stop ditchddos-xdp@v0
check "stopping an XDP instance leaves L7 running" active ditchddos
check "and serving" eventually status_is 200 /
systemctl start ditchddos-xdp@v0
check "the instance starts again on its own" active ditchddos-xdp@v0
check "with L7 still serving" eventually status_is 200 /

systemctl disable --now ditchddos-xdp@v0 "ditchddos-xdp@$uplink" 2>/dev/null
check "disabling the instances drops the dependency" \
	bash -c "! systemctl show -p Wants --value ditchddos | grep -q ditchddos-xdp"
python3 - <<'PY'
import json
path = "/etc/ditchddos/config.json"
config = json.load(open(path))
config["role"] = {"mode": "all", "xdp": False}
with open(path, "w") as out:
    json.dump(config, out, indent=2)
PY
systemctl restart ditchddos
check "without XDP the node runs at L7 alone" eventually status_is 200 /
check "and says so" journal_has ditchddos 'Running without XDP requirement'

echo "--- systemd-analyze security ditchddos.service"
systemd-analyze security --no-pager ditchddos.service | tail -n 1
if [ "$failures" -ne 0 ]; then
	echo "--- journal of ditchddos.service"
	journalctl -b -u ditchddos --no-pager -o cat | tail -n 40
fi
echo "$failures failures"
[ "$failures" -eq 0 ]
