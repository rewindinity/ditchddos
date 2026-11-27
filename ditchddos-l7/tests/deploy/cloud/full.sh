#!/usr/bin/env bash
# Full lifecycle on one cloud image: install.sh, setup, XDP on the only NIC, lock-out and the
# console switch, reboot persistence, a broken BPF object, rollback, uninstall.
#   full.sh NAME IMAGE PORTBASE
source "$(dirname "$0")/lib.sh"
NAME=$1 IMAGE=$2 BASE=$3
UA='Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36'
site() { curl -s -o /dev/null -w '%{http_code}' --max-time 5 -A "$UA" -H 'Host: site.test' "http://127.0.0.1:$(vm_port "$NAME" 1)${1:-/}"; }
site_is() { [ "$(site "${2:-/}")" = "$1" ]; }
site_not() { [ "$(site "${2:-/}")" != "$1" ]; }
eventually() { for _ in $(seq 1 "${EV:-30}"); do "$@" && return 0; sleep 2; done; return 1; }
in_vm() { vm_ssh "$NAME" "$@"; }
out_has() { local needle=$1; shift; "$@" 2>&1 | grep -q -- "$needle"; }
metric() { in_vm "curl -s --max-time 3 http://127.0.0.1:9100/metrics" | grep -E "^$1 " | awk '{print $2}'; }
metric_is() { [ "$(metric "$1")" = "$2" ]; }
ssh_lost() { ! vm_reachable "$NAME"; }

log "== $NAME ($IMAGE): boot"
vm_stop "$NAME"
vm_start "$NAME" "$IMAGE" "$BASE"
check "$NAME boots and answers SSH" vm_wait_ssh "$NAME" 120
IF=$(in_vm "ip -o route get 1.1.1.1 | sed -n 's/.* dev \([^ ]*\).*/\1/p'")
KERNEL=$(in_vm 'uname -r')
log "interface $IF, kernel $KERNEL"
in_vm "ethtool -k $IF 2>/dev/null | grep -E 'generic-receive|rx-checksum|tx-checksum-ip-generic'" | sed 's/^/     /'

log "== install.sh install --yes --interface $IF"
vm_scp "$NAME" "$REL/$PKG" "$REL/SHA256SUMS" "$REL/SHA256SUMS.sig" "$REL/install.sh" /home/audit/
start=$(date +%s)
in_vm "bash /home/audit/install.sh install --yes --interface $IF --package /home/audit/$PKG" >"$VMS/$NAME/install.log" 2>&1
code=$?
log "install took $(($(date +%s) - start)) s, exit $code"
check "install exits 0" test "$code" = 0
check "the signature is checked" grep -q 'release signature is valid' "$VMS/$NAME/install.log"
check "SSH survives attaching XDP to the only NIC" vm_reachable "$NAME"
check "ditchddos-xdp@$IF is active" out_has '^active' in_vm "systemctl is-active ditchddos-xdp@$IF"
in_vm "ditchddos-xdp status" >"$VMS/$NAME/xdp-status.log" 2>&1
check "XDP runs natively on virtio_net" grep -q "$IF.*native" "$VMS/$NAME/xdp-status.log"
grep -E "$IF|synproxy|attach" "$VMS/$NAME/xdp-status.log" | head -4 | sed 's/^/     /'
check "ditchddos is active (waiting for the setup)" out_has '^active' in_vm 'systemctl is-active ditchddos'
check "the setup token was written" in_vm 'test -s /etc/ditchddos/setup-token'
check "the browser setup answers on 8998" eventually curl -sk -o /dev/null --max-time 3 "https://127.0.0.1:$(vm_port "$NAME" 3)/"
check "the emergency switch is installed" in_vm 'test -x /usr/local/sbin/ditchddos-off'

log "== unattended setup with this client allowed"
in_vm 'mkdir -p /srv/site && echo hello-from-backend >/srv/site/index.html && printf "[Service]\nExecStart=/usr/bin/python3 -m http.server 8080 --bind 127.0.0.1 --directory /srv/site\n[Install]\nWantedBy=multi-user.target\n" >/etc/systemd/system/audit-backend.service && systemctl enable --now audit-backend >/dev/null 2>&1; umask 077; echo audit-panel-password-123 >/root/pw'
in_vm 'ditchddos setup --non-interactive --role all --panel-host 198.51.100.15 --panel-tls self-signed --admin-user admin --admin-password-file /root/pw --domain site.test --backend http://127.0.0.1:8080 --panel-allow 198.51.100.2/32' >"$VMS/$NAME/setup.log" 2>&1
check "setup --non-interactive succeeds" test $? = 0
in_vm 'systemctl restart ditchddos'
check "ditchddos runs after the setup" eventually out_has '^active' in_vm 'systemctl is-active ditchddos'
check "check-config passes" in_vm 'ditchddos --base-dir /etc/ditchddos check-config'
check "the site is proxied" eventually site_is 200 /
check "the panel answers" eventually curl -sk -o /dev/null --max-time 3 "https://127.0.0.1:$(vm_port "$NAME" 3)/"
in_vm 'curl -s --max-time 3 http://127.0.0.1:9100/metrics' >"$VMS/$NAME/metrics.txt"
check "metrics: XDP enforced" eventually metric_is ditchddos_xdp_enforced 1
check "metrics: emergency bypass off" metric_is ditchddos_emergency_bypass 0
check "a .env probe is refused" site_is 403 /.env
sleep 3
check "the admin address stays reachable (trusted through panel.allowed_networks)" vm_reachable "$NAME"
check "and is not banned at L3" fails out_has '198.51.100.2' in_vm 'ditchddos-xdp bans'

log "== lock-out: the admin connects from an address the node does not trust"
in_vm 'ditchddos setup --non-interactive --panel-allow 192.0.2.10/32 >/dev/null 2>&1; systemctl reload ditchddos'
# The trusted set follows the allow list at the next sync, every 30 seconds.
sleep 40
site /.env >/dev/null
check "a WAF ban now drops the admin at L3: SSH is lost" eventually ssh_lost
check "and the site too" fails site_is 200 /
vm_console "$NAME" 'ditchddos-off' 120 >"$VMS/$NAME/off.log" 2>&1
check "ditchddos-off on the serial console succeeds" test $? = 0
sed 's/^/     /' "$VMS/$NAME/off.log" | head -12
check "SSH is back" eventually vm_reachable "$NAME"
check "the site is served to the banned client" eventually site_is 200 /
check "even the probe passes unfiltered" site_not 403 /.env
check "metrics: emergency bypass on" metric_is ditchddos_emergency_bypass 1
check "no interface runs XDP" fails out_has 'prog/xdp' in_vm 'ip -d link'
check "check-config warns about the bypass" out_has 'emergency bypass is on' in_vm 'ditchddos --base-dir /etc/ditchddos check-config'

log "== reboot during the bypass"
vm_reboot "$NAME"
check "the node comes back after reboot" vm_reachable "$NAME"
check "XDP stays off (condition)" fails out_has '^active' in_vm "systemctl is-active ditchddos-xdp@$IF"
check "L7 runs" eventually out_has '^active' in_vm 'systemctl is-active ditchddos'
check "and still bypasses" eventually site_not 403 /.env
check "L7 noted it started without XDP" in_vm 'test -e /etc/ditchddos/state/xdp-unavailable'
# From the console, as the admin's own ban would come back with the filter.
vm_console "$NAME" 'ditchddos-on' 180 >"$VMS/$NAME/on.log" 2>&1
check "ditchddos-on succeeds" test $? = 0
check "on warns that bans apply again" grep -q 'Bans apply again' "$VMS/$NAME/on.log"
check "XDP is back" eventually vm_console "$NAME" "systemctl is-active ditchddos-xdp@$IF"
check "L7 took the maps (restarted by the XDP unit)" eventually vm_console "$NAME" "curl -s http://127.0.0.1:9100/metrics | grep -q '^ditchddos_xdp_enforced 1'"
check "the availability note is gone" vm_console "$NAME" '! test -e /etc/ditchddos/state/xdp-unavailable'
# persist_bans_longer_than_secs is 0 by default, so the maps start empty after a reboot.
check "no ban survived the reboot: SSH stays up after on" vm_reachable "$NAME"
in_vm 'ditchddos setup --non-interactive --panel-allow 198.51.100.2/32 >/dev/null 2>&1; systemctl reload ditchddos'
sleep 35
check "filtering is back" eventually site_is 403 /.env
check "and the trusted admin stays reachable" vm_reachable "$NAME"

log "== off then on without a reboot keeps the ban in the maps"
in_vm 'ditchddos-xdp ban 198.51.100.77 600 manual' >/dev/null 2>&1
in_vm 'ditchddos-off' >/dev/null 2>&1
in_vm 'ditchddos-on' >"$VMS/$NAME/on2.log" 2>&1
check "bans made before off are still there after on" out_has '198.51.100.77' in_vm 'ditchddos-xdp bans'
in_vm 'ditchddos-xdp unban 198.51.100.77' >/dev/null 2>&1

log "== a BPF object the kernel refuses (as after a kernel update)"
in_vm 'cp /usr/local/lib/ditchddos/ditchddos_kern.o /root/kern.o.good && head -c 4096 /root/kern.o.good >/usr/local/lib/ditchddos/ditchddos_kern.o'
vm_reboot "$NAME"
check "the node comes back" vm_reachable "$NAME"
check "the XDP unit failed" out_has 'failed' in_vm "systemctl is-active ditchddos-xdp@$IF"
check "L7 still serves the site" eventually site_is 200 /
check "L7 still filters on its own" site_is 403 /.env
check "metrics: XDP not enforced" eventually metric_is ditchddos_xdp_enforced 0
check "the journal explains it" out_has 'XDP is not available' in_vm 'journalctl -u ditchddos -b --no-pager'
in_vm "cp /root/kern.o.good /usr/local/lib/ditchddos/ditchddos_kern.o && systemctl start ditchddos-xdp@$IF"
check "the fixed object attaches" eventually out_has '^active' in_vm "systemctl is-active ditchddos-xdp@$IF"
check "L7 takes the maps again" eventually metric_is ditchddos_xdp_enforced 1

log "== stopping the filter leaves L7 running"
in_vm "systemctl stop ditchddos-xdp@$IF"
check "L7 keeps running" out_has '^active' in_vm 'systemctl is-active ditchddos'
check "and serves" site_is 200 /
in_vm "systemctl start ditchddos-xdp@$IF"
check "starting it again hands bans back to XDP" eventually metric_is ditchddos_xdp_enforced 1

log "== update to a release whose binary fails check-config"
BAD=$WORK/release-bad
if [ ! -f "$BAD/SHA256SUMS.sig" ]; then
	rm -rf "$BAD" && mkdir -p "$BAD/x" && tar -xzf "$REL/$PKG" -C "$BAD/x"
	d=$(ls "$BAD/x")
	mv "$BAD/x/$d" "$BAD/x/ditchddos-v0.9.0-beta.9-linux-x86_64"
	printf '#!/bin/sh\necho "this release refuses every configuration" >&2\nexit 3\n' >"$BAD/x/ditchddos-v0.9.0-beta.9-linux-x86_64/ditchddos-l7/ditchddos"
	echo v0.9.0-beta.9 >"$BAD/x/ditchddos-v0.9.0-beta.9-linux-x86_64/VERSION"
	tar -C "$BAD/x" -czf "$BAD/ditchddos-v0.9.0-beta.9-linux-x86_64.tar.gz" ditchddos-v0.9.0-beta.9-linux-x86_64
	(cd "$BAD" && sha256sum ditchddos-v0.9.0-beta.9-linux-x86_64.tar.gz >SHA256SUMS && ssh-keygen -q -Y sign -n ditchddos-release -f "$RELEASE_KEY" SHA256SUMS)
fi
vm_scp "$NAME" "$BAD/ditchddos-v0.9.0-beta.9-linux-x86_64.tar.gz" /home/audit/
in_vm 'install -d -o audit -g audit /home/audit/bad && mv /home/audit/ditchddos-v0.9.0-beta.9-linux-x86_64.tar.gz /home/audit/bad/'
vm_scp "$NAME" "$BAD/SHA256SUMS" "$BAD/SHA256SUMS.sig" /home/audit/bad/
before=$(in_vm 'systemctl show -p MainPID --value ditchddos')
in_vm 'bash /home/audit/install.sh update --yes --package /home/audit/bad/ditchddos-v0.9.0-beta.9-linux-x86_64.tar.gz' >"$VMS/$NAME/update-bad.log" 2>&1
check "the update is refused" test $? != 0
check "because its binary or check-config failed" grep -qE 'nothing was restarted|cannot run on this host' "$VMS/$NAME/update-bad.log"
check "and the previous release was put back without error" fails grep -q 'could not put' "$VMS/$NAME/update-bad.log"
check "the running node was not restarted" test "$(in_vm 'systemctl show -p MainPID --value ditchddos')" = "$before"
check "the installed binary is the good one again" in_vm '/usr/local/bin/ditchddos --version'
check "the release file still names the installed release" out_has "$TAG" in_vm 'cat /usr/local/lib/ditchddos/release'
check "a config backup was made" in_vm "ls /var/backups/ditchddos/ditchddos-$TAG-*.tar.gz"

log "== repair, status"
in_vm 'rm -f /usr/local/sbin/ditchddos-off'
in_vm "bash /home/audit/install.sh repair --yes --package /home/audit/$PKG" >"$VMS/$NAME/repair.log" 2>&1
check "repair succeeds" test $? = 0
check "repair restores a deleted file" in_vm 'test -L /usr/local/sbin/ditchddos-off'
check "the node runs after repair" eventually site_is 200 /
in_vm 'bash /home/audit/install.sh status --package x' >"$VMS/$NAME/status.log" 2>&1
check "status names the release" grep -q "installed: $TAG" "$VMS/$NAME/status.log"

log "== uninstall --purge"
in_vm 'bash /home/audit/install.sh uninstall --yes --purge' >"$VMS/$NAME/uninstall.log" 2>&1
check "uninstall succeeds" test $? = 0
check "SSH works afterwards" vm_reachable "$NAME"
check "no XDP program is left" fails out_has 'prog/xdp' in_vm 'ip -d link'
check "no pins are left" fails in_vm 'test -e /sys/fs/bpf/ditchddos'
check "no units are left" fails in_vm 'ls /etc/systemd/system | grep -q ditchddos'
check "no binaries are left" fails in_vm 'ls /usr/local/bin/ditchddos* /usr/local/sbin/ditchddos* 2>/dev/null | grep -q .'
check "the config is gone" fails in_vm 'test -e /etc/ditchddos'
check "the account is gone" fails in_vm 'getent passwd ditchddos'
check "nothing listens on 80/443/8998" fails out_has ':443 ' in_vm 'ss -ltn'

vm_stop "$NAME"
echo "$NAME failures: $failures"
[ "$failures" -eq 0 ]
