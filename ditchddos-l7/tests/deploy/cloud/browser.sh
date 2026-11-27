#!/usr/bin/env bash
# The browser setup wizard and every panel view in Chromium and Firefox, then spot checks of a
# configured node from outside: auth, headers, TLS versions, exposed ports, hardening, memory.
#   browser.sh NAME IMAGE PORTBASE
source "$(dirname "$0")/lib.sh"
NAME=$1 IMAGE=$2 BASE=$3
B=$WORK/browser
in_vm() { vm_ssh "$NAME" "$@"; }
out_has() { local needle=$1; shift; "$@" 2>&1 | grep -qi -- "$needle"; }
eventually() { for _ in $(seq 1 "${EV:-30}"); do "$@" && return 0; sleep 2; done; return 1; }
PANEL="https://127.0.0.1:$(( BASE + 3 ))"

log "== $NAME ($IMAGE): browser setup and panel"
vm_stop "$NAME"
vm_start "$NAME" "$IMAGE" "$BASE"
check "$NAME boots" vm_wait_ssh "$NAME" 120
IF=$(in_vm "ip -o route get 1.1.1.1 | sed -n 's/.* dev \([^ ]*\).*/\1/p'")
vm_scp "$NAME" "$REL/$PKG" "$REL/SHA256SUMS" "$REL/SHA256SUMS.sig" "$REL/install.sh" /home/audit/
in_vm 'mkdir -p /srv/site && echo hello >/srv/site/index.html && printf "[Service]\nExecStart=/usr/bin/python3 -m http.server 8080 --bind 127.0.0.1 --directory /srv/site\n[Install]\nWantedBy=multi-user.target\n" >/etc/systemd/system/audit-backend.service && systemctl enable --now audit-backend >/dev/null 2>&1'
in_vm "bash /home/audit/install.sh install --yes --interface $IF --package /home/audit/$PKG" >"$VMS/$NAME/install.log" 2>&1
check "install exits 0" test $? = 0
TOKEN=$(in_vm 'cat /etc/ditchddos/setup-token')
check "a setup token exists" test -n "$TOKEN"
check "the wizard refuses the API without the token" out_has '401' curl -sk -o /dev/null -w '%{http_code}' "$PANEL/api/setup/state"
check "a wrong token is refused" out_has '40' curl -sk -o /dev/null -w '%{http_code}' -X POST -H 'X-Ditch-Setup: 1' -H 'Content-Type: application/json' --data '{"token":"0000"}' "$PANEL/api/setup/session"

export PLAYWRIGHT_BROWSERS_PATH=$B/pw
# Node resolves `playwright` from the script's own directory, so the script runs from beside it.
cp "$HERE/panel.mjs" "$B/panel.mjs"
(cd "$B" && node panel.mjs chromium "$PANEL" "$TOKEN" "$B/out-$NAME" setup) >"$VMS/$NAME/chromium.log" 2>&1
check "the wizard finishes in Chromium" grep -q 'panel url: https' "$VMS/$NAME/chromium.log"
grep -E '^step|^setup-error|panel url' "$VMS/$NAME/chromium.log" | sed 's/^/     /'
check "Chromium: no console error, CSP violation or failed request" grep -q '^issues: 0$' "$VMS/$NAME/chromium.log"
grep -E '^(console|pageerror|requestfailed|http|empty-view|setup-error):' "$VMS/$NAME/chromium.log" | sort | uniq -c | sort -rn | head -15 | sed 's/^/     /'
(cd "$B" && node panel.mjs firefox "$PANEL" x "$B/out-$NAME" panel "$(cat "$B/out-$NAME/panel-url")") >"$VMS/$NAME/firefox.log" 2>&1
check "Firefox: every view without errors" grep -q '^issues: 0$' "$VMS/$NAME/firefox.log"
grep -E '^(console|pageerror|requestfailed|http|empty-view):' "$VMS/$NAME/firefox.log" | sort | uniq -c | sort -rn | head -15 | sed 's/^/     /'

log "== spot checks"
check "the setup API is gone after the setup" fails out_has '^200' curl -sk -o /dev/null -w '%{http_code}' "$PANEL/api/setup/state"
check "the panel API wants a session" out_has '401' curl -sk -o /dev/null -w '%{http_code}' "$PANEL/api/overview"
curl -sk -D - -o /dev/null "$PANEL/" >"$VMS/$NAME/panel-headers.txt"
for h in content-security-policy x-content-type-options referrer-policy x-frame-options; do
	check "panel sends $h" grep -qi "^$h:" "$VMS/$NAME/panel-headers.txt"
done
grep -qi '^strict-transport-security:' "$VMS/$NAME/panel-headers.txt" ||
	echo "     note: the panel sends no HSTS (prod-audit.md PA-13)"
check "the panel CSP has no unsafe-inline scripts" fails grep -qiE "script-src[^;]*unsafe-inline" "$VMS/$NAME/panel-headers.txt"
check "the panel refuses TLS 1.1" fails openssl s_client -connect "127.0.0.1:$((BASE + 3))" -tls1_1 </dev/null
check "the panel speaks TLS 1.3" openssl s_client -connect "127.0.0.1:$((BASE + 3))" -tls1_3 </dev/null
in_vm 'ss -ltnuH' | awk '{print $1, $5}' | sort -u >"$VMS/$NAME/listening.txt"
sed 's/^/     listening: /' "$VMS/$NAME/listening.txt"
check "metrics listen on loopback only" fails grep -vE '127\.0\.0\.1:9100|\[::1\]:9100' <(grep ':9100' "$VMS/$NAME/listening.txt")
in_vm 'systemd-analyze security ditchddos.service --no-pager 2>/dev/null | tail -1' | sed 's/^/     /'
rss=$(in_vm 'ps -o rss= -C ditchddos | head -1')
log "L7 RSS after setup and the browser run: $((rss / 1024)) MiB"
echo "RSS $NAME $((rss / 1024))" >>"$RESULTS"
in_vm 'journalctl -u ditchddos --no-pager -p warning -o cat' | sort | uniq -c | sort -rn | head -12 >"$VMS/$NAME/warnings.txt"
sed 's/^/     journal: /' "$VMS/$NAME/warnings.txt"
vm_stop "$NAME"
echo "$NAME failures: $failures"
[ "$failures" -eq 0 ]
