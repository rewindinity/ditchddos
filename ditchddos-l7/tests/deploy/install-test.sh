#!/usr/bin/env bash
# Tests install.sh as root would run it, without root and without touching this machine: a user and
# mount namespace (`unshare -rm`) puts overlays and tmpfs over /etc, /usr/local and /var, systemctl
# and the account tools are stubs, and three packages built from the debug binary stand in for
# releases. Covers checksum refusals, install, update
# with a configuration backup, rollback after a crash or a refused configuration, repair,
# uninstall with and without --purge, and the menu through a terminal (`script`).
#
#   ditchddos-l7/tests/deploy/install-test.sh       (about a minute after the debug build)
#
# Needs unprivileged user namespaces with overlayfs (kernel 5.11 or newer) and script.
set -u

if [ "${1:-}" != --inside ]; then
	set -e
	repo=$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)
	work=$(mktemp -d)
	trap 'rm -rf "$work"' EXIT
	(cd "$repo/ditchddos-l7" && cargo build --quiet --bin ditchddos)
	# The package target with the debug binary, which is all the installer needs.
	PROFILE=dev BIN=target/debug/ditchddos make -s -C "$repo" package VERSION=v0.9.0-test.1 TAG=linux \
		ARCH=x86_64 PKGDIR="$work/build" L7_TARGET=target >/dev/null
	stage="$work/build/ditchddos-v0.9.0-test.1-linux-x86_64"
	strip "$stage/ditchddos-l7/ditchddos"
	for n in 1 2 3; do
		v="v0.9.0-beta.$n"
		mkdir -p "$work/pkgs/beta$n"
		cp -a "$stage" "$work/pkgs/beta$n/ditchddos-$v-linux-x86_64"
		echo "$v" >"$work/pkgs/beta$n/ditchddos-$v-linux-x86_64/VERSION"
		# beta.3 has a binary of its own, so that a rollback can be told apart.
		[ "$n" = 3 ] && printf '\n#beta3\n' >>"$work/pkgs/beta$n/ditchddos-$v-linux-x86_64/ditchddos-l7/ditchddos"
		tar -C "$work/pkgs/beta$n" -czf "$work/pkgs/beta$n/ditchddos-$v-linux-x86_64.tar.gz" \
			"ditchddos-$v-linux-x86_64"
		rm -rf "$work/pkgs/beta$n/ditchddos-$v-linux-x86_64"
	done
	rm -rf "$work/build"
	unshare -rm bash "${BASH_SOURCE[0]}" --inside "$work" "$repo"
	exit
fi

R=$2
REPO=$3
PKGS=$R/pkgs
failures=0

check() {
	local what=$1
	shift
	if "$@" >/dev/null 2>&1; then echo "ok   $what"; else
		echo "FAIL $what"
		failures=$((failures + 1))
	fi
}
fails() { ! "$@"; }
has() { grep -q -- "$1" "$2"; }

for d in etc usrlocal var; do
	rm -rf "$R/ov/$d"
	mkdir -p "$R/ov/$d/u" "$R/ov/$d/w"
done
mount -t overlay overlay -o "lowerdir=/etc,upperdir=$R/ov/etc/u,workdir=$R/ov/etc/w" /etc
mount -t tmpfs tmpfs /usr/local
# Host root's directories show as nobody's here, so the ones the installer writes into are fresh.
mount -t tmpfs tmpfs /etc/systemd/system
mount -t tmpfs tmpfs /var

# Stubs for what needs the real root or a running systemd.
mkdir -p "$R/stubs" "$R/state"
rm -f "$R/state/"*
cat >"$R/stubs/systemctl" <<'EOF'
#!/bin/bash
R=__R__
echo "systemctl $*" >>"$R/state/systemctl.log"
case "$1" in
is-active)
	unit=${*: -1}
	if [ "$unit" = ditchddos ] || [ "$unit" = ditchddos.service ]; then
		[ -e "$R/state/active" ] && { [ "$2" = --quiet ] || echo active; exit 0; }
	fi
	[ "$2" = --quiet ] || echo inactive
	exit 3
	;;
show)
	n=$(cat "$R/state/nrestarts" 2>/dev/null || echo 0)
	if [ "$n" = pending ]; then echo 0; echo 1 >"$R/state/nrestarts"; else echo "$n"; fi
	;;
restart)
	if [ -e "$R/state/crash" ] && [ ! -e "$R/state/crashed" ]; then
		touch "$R/state/crashed"
		echo pending >"$R/state/nrestarts"
		# The new binary keeps running, as under systemd, so writing over it fails with ETXTBSY: it
		# blocks reading a FIFO where it expects config.json.
		mkdir -p "$R/state/hold" && rm -f "$R/state/hold/config.json" && mkfifo "$R/state/hold/config.json"
		setsid /usr/local/bin/ditchddos --base-dir "$R/state/hold" check-config >/dev/null 2>&1 </dev/null &
		echo $! >"$R/state/held.pid"
		echo '{"listeners": {}, "written_by_new_release": true}' >/etc/ditchddos/config.json
	fi
	;;
is-enabled) echo disabled ;;
list-units) ;;
esac
exit 0
EOF
sed -i "s|__R__|$R|" "$R/stubs/systemctl"
printf '#!/bin/sh\nexit 0\n' >"$R/stubs/journalctl"
for tool in chown systemd-sysusers userdel groupdel; do printf '#!/bin/sh\nexit 0\n' >"$R/stubs/$tool"; done
# Keeps what would go over the network: the URL, whether plain HTTP was allowed, and the headers.
cat >"$R/stubs/curl" <<'EOF'
#!/bin/bash
R=__R__
url=${*: -1}
headers="" proto=any
while [ $# -gt 0 ]; do
	case "$1" in
	-H) case "$2" in @*) headers="$headers $(cat "${2#@}")" ;; *) headers="$headers $2" ;; esac; shift ;;
	--proto) proto=$2; shift ;;
	esac
	shift
done
echo "$url proto:$proto$headers" >>"$R/state/curl.log"
case "$url" in
https://api.github.com/*) cat "$R/state/release.json" 2>/dev/null || exit 22 ;;
*) exit 22 ;;
esac
EOF
sed -i "s|__R__|$R|" "$R/stubs/curl"
chmod +x "$R/stubs/"*
export PATH="$R/stubs:$PATH"
export DITCHDDOS_HEALTH_SECS=2

inst() { bash "$REPO/install.sh" "$@" </dev/null; }

sums() { # dir
	(cd "$1" && sha256sum ./*.tar.gz | sed 's| \./| |' >SHA256SUMS)
}

echo "--- status and refusals"
inst status --package "$PKGS/beta1/ditchddos-v0.9.0-beta.1-linux-x86_64.tar.gz" >"$R/out" 2>&1
check "status: nothing installed" has 'installed: none' "$R/out"
check "uninstall with nothing installed exits 0" inst uninstall
sums "$PKGS/beta1"
# A hash of zeros, so the change never depends on what the real one starts with.
sed -i 's/^[0-9a-f]\{64\}/0000000000000000000000000000000000000000000000000000000000000000/' "$PKGS/beta1/SHA256SUMS"
check "a wrong checksum is refused" fails inst install --l7-only --yes \
	--package "$PKGS/beta1/ditchddos-v0.9.0-beta.1-linux-x86_64.tar.gz"
check "and nothing was installed" test ! -e /usr/local/bin/ditchddos
rm -f "$PKGS/beta1/SHA256SUMS"
check "a package without SHA256SUMS is refused" fails inst install --l7-only --yes \
	--package "$PKGS/beta1/ditchddos-v0.9.0-beta.1-linux-x86_64.tar.gz"
sums "$PKGS/beta1"
sums "$PKGS/beta2"
sums "$PKGS/beta3"

echo "--- install L7 only"
inst install --l7-only --yes --package "$PKGS/beta1/ditchddos-v0.9.0-beta.1-linux-x86_64.tar.gz" >"$R/out" 2>&1
check "install exits 0" has 'Installed DitchDDoS v0.9.0-beta.1' "$R/out"
check "L7 binary installed" test -x /usr/local/bin/ditchddos
check "no XDP loader with --l7-only" test ! -e /usr/local/bin/ditchddos-xdp
check "release recorded" has 'v0.9.0-beta.1' /usr/local/lib/ditchddos/release
check "emergency switch installed" test -x /usr/local/sbin/ditchddos-emergency
check "ditchddos-off links to it" test "$(readlink /usr/local/sbin/ditchddos-off)" = ditchddos-emergency
check "the switch knows the config dir" has 'CONFDIR="/etc/ditchddos"' /usr/local/sbin/ditchddos-emergency
check "L7 unit installed" test -e /etc/systemd/system/ditchddos.service
inst install --yes --package "$PKGS/beta1/ditchddos-v0.9.0-beta.1-linux-x86_64.tar.gz" >"$R/out" 2>&1
check "installing over it goes the update way" has 'is already installed' "$R/out"
check "an update with nothing to do exits 0" inst update --yes \
	--package "$PKGS/beta1/ditchddos-v0.9.0-beta.1-linux-x86_64.tar.gz"
check "status exits 0" inst status --package x
check "uninstall without a terminal needs --yes" fails inst uninstall
check "and removes nothing then" test -x /usr/local/bin/ditchddos
check "and finds it up to date" has 'up to date' "$R/out"

echo "--- the node started by hand as root"
# The host root's directories belong to `nobody` here.
script -qec "/usr/local/bin/ditchddos --base-dir /usr/share" /dev/null >"$R/out" 2>&1 </dev/null
check "it does not run on another account's directory" has 'belongs to nobody, so the node does not run' "$R/out"

echo "--- what is downloaded, and from where"
rm -f "$R/state/curl.log"
GITHUB_TOKEN=s3cret DITCHDDOS_DOWNLOAD_BASE=http://mirror.example inst status >"$R/out" 2>&1
GITHUB_TOKEN=s3cret DITCHDDOS_DOWNLOAD_BASE=http://mirror.example \
	inst update --version v0.9.9 --yes >"$R/out" 2>&1
check "GitHub gets the token over HTTPS" has '^https://api.github.com/.*proto:=https.*s3cret' "$R/state/curl.log"
check "the mirror is asked for the package" has '^http://mirror.example/v0.9.9/.*proto:any' "$R/state/curl.log"
check "and never gets the token" fails has '^http://mirror.example.*s3cret' "$R/state/curl.log"

mkdir -p "$R/shared" "$R/own"
for dir in shared own; do
	cp "$REPO/update.sh" "$R/$dir/"
	echo "touch '$R/state/ran-$dir'" >"$R/$dir/install.sh"
	chmod 755 "$R/$dir" "$R/$dir/install.sh"
done
chmod 1777 "$R/shared"
bash "$R/shared/update.sh" >"$R/out" 2>&1 </dev/null
check "update.sh leaves an install.sh others could have put there" test ! -e "$R/state/ran-shared"
check "and downloads one" has 'releases/latest/download/install.sh' "$R/state/curl.log"
bash "$R/own/update.sh" >"$R/out" 2>&1 </dev/null
check "update.sh runs the install.sh of a directory of ours" test -e "$R/state/ran-own"

cp /usr/local/lib/ditchddos/release "$R/release.before"
for case in "v1.2.0-rc.1 v1.1.9 stays" "v1.2.0 v1.2.0-rc.3 stays" "v1.2.0-rc.1 v1.2.0 moves" "v1.2.9 v1.2.10 moves"; do
	read -r from to what <<<"$case"
	echo "$from" >/usr/local/lib/ditchddos/release
	printf '  "tag_name": "%s",\n' "$to" >"$R/state/release.json"
	inst update --yes >"$R/out" 2>&1
	if [ "$what" = stays ]; then
		check "an update from $from does not go back to $to" has 'nothing to do' "$R/out"
	else
		check "an update from $from goes to $to" has "Downloading DitchDDoS $to" "$R/out"
	fi
done
cp "$R/release.before" /usr/local/lib/ditchddos/release
rm -f "$R/state/release.json"

echo "--- uninstall, keeping the configuration"
echo marker >/etc/ditchddos/emergency-off
inst uninstall --yes >"$R/out" 2>&1
check "uninstall exits 0" test $? = 0
check "binary removed" test ! -e /usr/local/bin/ditchddos
check "unit removed" test ! -e /etc/systemd/system/ditchddos.service
check "switch removed" test ! -e /usr/local/sbin/ditchddos-off
check "config dir kept" test -d /etc/ditchddos
check "an old emergency marker is removed" test ! -e /etc/ditchddos/emergency-off

echo "--- install both layers"
inst install --yes --package "$PKGS/beta1/ditchddos-v0.9.0-beta.1-linux-x86_64.tar.gz" >"$R/out" 2>&1
check "install exits with both layers" test -x /usr/local/bin/ditchddos-xdp
check "BPF object installed" test -e /usr/local/lib/ditchddos/ditchddos_kern.o
check "XDP unit has the emergency condition" \
	has 'ConditionPathExists=!/etc/ditchddos/emergency-off' /etc/systemd/system/ditchddos-xdp@.service
check "XDP unit is wanted, not required" has '^WantedBy=ditchddos.service' /etc/systemd/system/ditchddos-xdp@.service
check "next steps are printed" has 'systemctl enable --now ditchddos-xdp@' "$R/out"

echo "--- update"
echo '{"listeners": {"http_bind": "127.0.0.1:0", "https_bind": "127.0.0.1:0"}}' >/etc/ditchddos/config.json
cp /etc/ditchddos/config.json "$R/config.before"
touch "$R/state/active"
# GNU tar ends with 1 when a file changed while it was read.
printf '#!/bin/sh\n%s "$@" || exit\ncase "$1" in -c*) exit 1 ;; esac\n' "$(command -v tar)" >"$R/stubs/tar"
chmod +x "$R/stubs/tar"
inst update --yes --package "$PKGS/beta2/ditchddos-v0.9.0-beta.2-linux-x86_64.tar.gz" >"$R/out" 2>&1
rm -f "$R/stubs/tar"
check "update reports success" has 'Updated DitchDDoS from v0.9.0-beta.1 to v0.9.0-beta.2' "$R/out"
check "check-config ran" has 'Checking the configuration' "$R/out"
check "release recorded" has 'v0.9.0-beta.2' /usr/local/lib/ditchddos/release
check "a backup of the config was made" sh -c 'ls /var/backups/ditchddos/ditchddos-v0.9.0-beta.1-*.tar.gz'
check "the backup holds config.json" sh -c 'tar -tzf /var/backups/ditchddos/ditchddos-v0.9.0-beta.1-*.tar.gz | grep -q etc/ditchddos/config.json'
check "L7 was restarted" has 'systemctl restart ditchddos' "$R/state/systemctl.log"
cp /usr/local/bin/ditchddos "$R/binary.beta2"

echo "--- a release that crashes after starting"
touch "$R/state/crash"
inst update --yes --package "$PKGS/beta3/ditchddos-v0.9.0-beta.3-linux-x86_64.tar.gz" >"$R/out" 2>&1
code=$?
check "the update fails" test "$code" -ne 0
check "and says the old release is back" has 'did not stay up; v0.9.0-beta.2 is back' "$R/out"
check "the release file still names beta.2" has 'v0.9.0-beta.2' /usr/local/lib/ditchddos/release
check "the beta.2 binary is back" cmp -s /usr/local/bin/ditchddos "$R/binary.beta2"
check "config.json is back as it was" cmp -s /etc/ditchddos/config.json "$R/config.before"
check "the rollback replaced a binary that was running" test -s "$R/state/held.pid"
kill "$(cat "$R/state/held.pid")" 2>/dev/null
rm -f "$R/state/crash" "$R/state/nrestarts"

echo "--- the same, with the session lost while it is watched"
rm -f "$R/state/crashed" "$R/state/held.pid"
touch "$R/state/crash"
script -qfec "bash $REPO/install.sh update --yes --package $PKGS/beta3/ditchddos-v0.9.0-beta.3-linux-x86_64.tar.gz" \
	/dev/null >"$R/out" 2>&1 </dev/null &
session=$!
for _ in $(seq 1 600); do
	[ -s "$R/state/held.pid" ] && break
	sleep 0.1
done
kill -KILL "$session"
for _ in $(seq 1 100); do
	cmp -s /usr/local/bin/ditchddos "$R/binary.beta2" && cmp -s /etc/ditchddos/config.json "$R/config.before" && break
	sleep 0.1
done
check "the new release was running when the session ended" test -s "$R/state/held.pid"
check "the beta.2 binary is back all the same" cmp -s /usr/local/bin/ditchddos "$R/binary.beta2"
check "and so is config.json" cmp -s /etc/ditchddos/config.json "$R/config.before"
sleep 1
kill "$(cat "$R/state/held.pid")" 2>/dev/null
rm -f "$R/state/crash" "$R/state/nrestarts"
cp "$R/binary.beta2" /usr/local/bin/ditchddos
cp "$R/config.before" /etc/ditchddos/config.json

echo "--- a configuration the new release refuses"
echo '{"listeners": {"http_bind": "not an address"}}' >/etc/ditchddos/config.json
inst update --yes --package "$PKGS/beta3/ditchddos-v0.9.0-beta.3-linux-x86_64.tar.gz" >"$R/out" 2>&1
check "the update stops before restarting" has 'nothing was restarted' "$R/out"
check "the beta.2 binary is still there" cmp -s /usr/local/bin/ditchddos "$R/binary.beta2"
cp "$R/config.before" /etc/ditchddos/config.json

echo "--- repair"
rm -f /usr/local/bin/ditchddos-xdp
inst repair --yes --package "$PKGS/beta2/ditchddos-v0.9.0-beta.2-linux-x86_64.tar.gz" >"$R/out" 2>&1
check "repair puts a deleted binary back" test -x /usr/local/bin/ditchddos-xdp

echo "--- uninstall --purge"
inst uninstall --yes --purge >"$R/out" 2>&1
check "uninstall --purge exits 0" test $? = 0
check "config dir removed" test ! -e /etc/ditchddos
check "backups removed" test ! -e /var/backups/ditchddos
check "lib dir removed" test ! -e /usr/local/lib/ditchddos
check "loader removed" test ! -e /usr/local/bin/ditchddos-xdp

echo "--- the menu, in a terminal"
(sleep 2; printf '1\n'; sleep 1; printf '2\n'; sleep 1; printf 'n\n'; sleep 15) |
	script -qec "bash $REPO/install.sh --package $PKGS/beta1/ditchddos-v0.9.0-beta.1-linux-x86_64.tar.gz" /dev/null \
	>"$R/out" 2>&1
check "the menu offers an installation" has 'Not installed.' "$R/out"
check "it asks what to install" has 'only L7, without XDP' "$R/out"
check "it asks whether to start" has 'Start DitchDDoS when the installation is done' "$R/out"
check "and installs what was chosen" test -x /usr/local/bin/ditchddos
check "without the layer left out" test ! -e /usr/local/bin/ditchddos-xdp
(sleep 2; printf '4\n'; sleep 1; printf 'y\n'; sleep 1; printf 'n\n'; sleep 8) |
	script -qec "bash $REPO/install.sh" /dev/null >"$R/out" 2>&1
check "the menu offers an uninstall" has 'uninstall' "$R/out"
check "which asks before deleting the configuration" has 'Also remove /etc/ditchddos' "$R/out"
check "and removes the binary" test ! -e /usr/local/bin/ditchddos
check "but keeps the configuration when told no" test -d /etc/ditchddos

echo "failures: $failures"
[ "$failures" -eq 0 ]
