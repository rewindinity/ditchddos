#!/usr/bin/env bash
# The short path on one more distribution: install, setup, XDP mode, the site, the emergency switch
# from the serial console, uninstall.   matrix.sh NAME IMAGE PORTBASE
source "$(dirname "$0")/lib.sh"
NAME=$1 IMAGE=$2 BASE=$3
UA='Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36'
site() { curl -s -o /dev/null -w '%{http_code}' --max-time 5 -A "$UA" -H 'Host: site.test' "http://127.0.0.1:$(vm_port "$NAME" 1)${1:-/}"; }
site_is() { [ "$(site "${2:-/}")" = "$1" ]; }
eventually() { for _ in $(seq 1 "${EV:-30}"); do "$@" && return 0; sleep 2; done; return 1; }
in_vm() { vm_ssh "$NAME" "$@"; }
out_has() { local needle=$1; shift; "$@" 2>&1 | grep -q -- "$needle"; }
metric() { in_vm "curl -s --max-time 3 http://127.0.0.1:9100/metrics" | grep -E "^$1 " | awk '{print $2}'; }
metric_is() { [ "$(metric "$1")" = "$2" ]; }

log "== $NAME ($IMAGE)"
vm_stop "$NAME"
vm_start "$NAME" "$IMAGE" "$BASE"
check "$NAME boots" vm_wait_ssh "$NAME" 120
IF=$(in_vm "ip -o route get 1.1.1.1 | sed -n 's/.* dev \([^ ]*\).*/\1/p'")
log "interface $IF, kernel $(in_vm 'uname -r'), $(in_vm 'ldd --version | head -1')"
vm_scp "$NAME" "$REL/$PKG" "$REL/SHA256SUMS" "$REL/SHA256SUMS.sig" "$REL/install.sh" /home/audit/
start=$(date +%s)
in_vm "bash /home/audit/install.sh install --yes --interface $IF --package /home/audit/$PKG" >"$VMS/$NAME/install.log" 2>&1
code=$?
log "install took $(($(date +%s) - start)) s, exit $code"
grep -E 'warning|error|Installing' "$VMS/$NAME/install.log" | sed 's/^/     /'
check "install exits 0" test "$code" = 0
xdp=$(in_vm "systemctl is-active ditchddos-xdp@$IF")
mode=$(in_vm 'ditchddos-xdp status 2>/dev/null' | grep -oE "$IF.*(native|generic)" | grep -oE 'native|generic' | head -1)
log "XDP unit: $xdp, mode: ${mode:-none}"
echo "RESULT $NAME kernel=$(in_vm 'uname -r') xdp=$xdp mode=${mode:-none}" >>"$RESULTS"
kernel=$(in_vm 'uname -r')
major=${kernel%%.*}
minor=${kernel#*.}
minor=${minor%%[!0-9]*}
if [ "$major" -gt 6 ] || { [ "$major" -eq 6 ] && [ "$minor" -ge 1 ]; }; then
	check "XDP attaches natively" test "$mode" = native
else
	check "a kernel before 6.1 gets L7 alone, with a warning" grep -q 'cannot run the XDP filter' "$VMS/$NAME/install.log"
fi
in_vm 'mkdir -p /srv/site && echo hello >/srv/site/index.html && printf "[Service]\nExecStart=/usr/bin/python3 -m http.server 8080 --bind 127.0.0.1 --directory /srv/site\n[Install]\nWantedBy=multi-user.target\n" >/etc/systemd/system/audit-backend.service && systemctl enable --now audit-backend >/dev/null 2>&1; umask 077; echo audit-panel-password-123 >/root/pw'
in_vm 'ditchddos setup --non-interactive --role all --panel-host 198.51.100.15 --panel-tls self-signed --admin-user admin --admin-password-file /root/pw --domain site.test --backend http://127.0.0.1:8080 --panel-allow 198.51.100.2/32 && systemctl restart ditchddos' >/dev/null 2>&1
check "the site is proxied" eventually site_is 200 /
check "a probe is refused" site_is 403 /.env
check "XDP enforces (metric)" eventually metric_is ditchddos_xdp_enforced "$([ "$xdp" = active ] && echo 1 || echo 0)"
vm_console "$NAME" 'ditchddos-off' 120 >/dev/null 2>&1
check "ditchddos-off from the serial console" test $? = 0
check "SSH still works" vm_reachable "$NAME"
check "the probe passes during the bypass" eventually fails site_is 403 /.env
in_vm 'ditchddos-on' >/dev/null 2>&1
check "ditchddos-on restores filtering" eventually site_is 403 /.env
in_vm 'bash /home/audit/install.sh uninstall --yes --purge' >"$VMS/$NAME/uninstall.log" 2>&1
check "uninstall --purge exits 0" test $? = 0
check "nothing is left" fails in_vm 'ls /etc/systemd/system /usr/local/bin /usr/local/sbin | grep -q ditchddos'
vm_stop "$NAME"
echo "$NAME failures: $failures"
[ "$failures" -eq 0 ]
