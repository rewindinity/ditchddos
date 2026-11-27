#!/usr/bin/env bash
# The previous commit (v0.1.0, installed with its own `make install`, as before install.sh existed)
# updated in place by the new install.sh.   upgrade.sh NAME IMAGE PORTBASE
source "$(dirname "$0")/lib.sh"
NAME=$1 IMAGE=$2 BASE=$3
OLD=${OLD_PACKAGE:?OLD_PACKAGE names the package of the release to update from}
UA='Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36'
site() { curl -s -o /dev/null -w '%{http_code}' --max-time 5 -A "$UA" -H 'Host: site.test' "http://127.0.0.1:$(vm_port "$NAME" 1)${1:-/}"; }
site_is() { [ "$(site "${2:-/}")" = "$1" ]; }
eventually() { for _ in $(seq 1 "${EV:-30}"); do "$@" && return 0; sleep 2; done; return 1; }
in_vm() { vm_ssh "$NAME" "$@"; }
out_has() { local needle=$1; shift; "$@" 2>&1 | grep -q -- "$needle"; }
metric() { in_vm "curl -s --max-time 3 http://127.0.0.1:9100/metrics" | grep -E "^$1 " | awk '{print $2}'; }
metric_is() { [ "$(metric "$1")" = "$2" ]; }

log "== $NAME ($IMAGE): upgrade from v0.1.0"
vm_stop "$NAME"
vm_start "$NAME" "$IMAGE" "$BASE"
check "$NAME boots" vm_wait_ssh "$NAME" 120
IF=$(in_vm "ip -o route get 1.1.1.1 | sed -n 's/.* dev \([^ ]*\).*/\1/p'")
log "interface $IF, kernel $(in_vm 'uname -r')"
in_vm 'command -v make >/dev/null || { apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq make >/dev/null; }; ldconfig -p | grep -q libelf.so.1 || DEBIAN_FRONTEND=noninteractive apt-get install -y -qq libelf1t64 >/dev/null 2>&1 || DEBIAN_FRONTEND=noninteractive apt-get install -y -qq libelf1 >/dev/null'
vm_scp "$NAME" "$OLD" /home/audit/old.tar.gz
in_vm 'cd /root && tar xzf /home/audit/old.tar.gz && cd ditchddos-v0.1.0-* && make install' >"$VMS/$NAME/old-install.log" 2>&1
check "v0.1.0 installs with make install" test $? = 0
in_vm "systemctl enable --now ditchddos-xdp@$IF" >"$VMS/$NAME/old-xdp.log" 2>&1
OLD_XDP=$(in_vm "systemctl is-active ditchddos-xdp@$IF")
log "v0.1.0 XDP unit: $OLD_XDP"
in_vm "journalctl -u ditchddos-xdp@$IF --no-pager -o cat | grep -E 'attached|failed|invalid access|combined stack' | head -3" | sed 's/^/     /'
check "v0.1.0 links the filter as required by L7" in_vm "test -L /etc/systemd/system/ditchddos.service.requires/ditchddos-xdp@$IF.service"
in_vm 'mkdir -p /srv/site && echo hello-from-backend >/srv/site/index.html && printf "[Service]\nExecStart=/usr/bin/python3 -m http.server 8080 --bind 127.0.0.1 --directory /srv/site\n[Install]\nWantedBy=multi-user.target\n" >/etc/systemd/system/audit-backend.service && systemctl enable --now audit-backend >/dev/null 2>&1; umask 077; echo audit-panel-password-123 >/root/pw'
in_vm 'ditchddos setup --non-interactive --role all --panel-host 198.51.100.15 --panel-tls self-signed --admin-user admin --admin-password-file /root/pw --domain site.test --backend http://127.0.0.1:8080 --panel-allow 198.51.100.2/32' >"$VMS/$NAME/old-setup.log" 2>&1
check "v0.1.0 setup succeeds" test $? = 0
in_vm 'systemctl enable --now ditchddos' >/dev/null 2>&1
if [ "$OLD_XDP" = active ]; then
	check "v0.1.0 serves the site" eventually site_is 200 /
else
	check "v0.1.0 cannot start at all without XDP (Requires=)" fails out_has '^active' in_vm 'systemctl is-active ditchddos'
fi
in_vm 'cp /etc/ditchddos/config.json /root/config.before'

log "== install.sh update to $TAG"
vm_scp "$NAME" "$REL/$PKG" "$REL/SHA256SUMS" "$REL/SHA256SUMS.sig" "$REL/install.sh" /home/audit/
in_vm "bash /home/audit/install.sh update --yes --package /home/audit/$PKG" >"$VMS/$NAME/update.log" 2>&1
code=$?
check "update exits 0" test "$code" = 0
grep -E 'Updated|Relinked|warning|error' "$VMS/$NAME/update.log" | sed 's/^/     /'
check "the old installation counts as unknown" grep -q "Updated DitchDDoS from unknown to $TAG" "$VMS/$NAME/update.log"
check "the requires link moved to wants" in_vm "test ! -e /etc/systemd/system/ditchddos.service.requires/ditchddos-xdp@$IF.service && test -L /etc/systemd/system/ditchddos.service.wants/ditchddos-xdp@$IF.service"
check "the new unit is Type=notify" out_has 'notify' in_vm 'systemctl show -p Type --value ditchddos'
check "a backup of the old config exists" in_vm 'ls /var/backups/ditchddos/ditchddos-unknown-*.tar.gz'
check "the config keeps its domain" out_has 'site.test' in_vm 'cat /etc/ditchddos/config.json'
check "L7 runs after the update" eventually out_has '^active' in_vm 'systemctl is-active ditchddos'
check "XDP runs after the update" eventually out_has '^active' in_vm "systemctl is-active ditchddos-xdp@$IF"
check "the site is served" eventually site_is 200 /
check "XDP enforces" eventually metric_is ditchddos_xdp_enforced 1
check "the watchdog is armed" out_has '30s' in_vm 'systemctl show -p WatchdogUSec --value ditchddos'
check "check-config passes on the migrated config" in_vm 'ditchddos --base-dir /etc/ditchddos check-config'
vm_reboot "$NAME"
check "after a reboot L7 runs" eventually out_has '^active' in_vm 'systemctl is-active ditchddos'
check "after a reboot XDP runs" eventually out_has '^active' in_vm "systemctl is-active ditchddos-xdp@$IF"
check "after a reboot the site is served" eventually site_is 200 /
vm_stop "$NAME"
echo "$NAME failures: $failures"
[ "$failures" -eq 0 ]
