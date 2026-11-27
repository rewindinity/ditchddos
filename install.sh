#!/usr/bin/env bash
# Installs, updates or removes DitchDDoS on this server, from a GitHub release or a local package.
#
#   curl -fsSL https://raw.githubusercontent.com/rewindinity/ditchddos/main/install.sh | sudo bash
#   sudo bash install.sh                      # a menu, when run in a terminal
#   sudo bash install.sh update --yes         # the same steps without questions, for automation
#
# Run in a terminal without an action, it asks what to do. Without a terminal it installs, or
# updates an existing installation, and asks nothing. See `install.sh --help`.
#
# An update keeps /etc/ditchddos, saves a copy of it first, checks the configuration with the new
# binary before restarting anything, watches the restarted node for a while, and puts the previous
# release back if any of that fails.
set -euo pipefail

REPO="${DITCHDDOS_REPO:-rewindinity/ditchddos}"
PREFIX=/usr/local
BINDIR="$PREFIX/bin"
SBINDIR="$PREFIX/sbin"
LIBDIR="$PREFIX/lib/ditchddos"
CONFDIR=/etc/ditchddos
UNITDIR=/etc/systemd/system
PIN_DIR=/sys/fs/bpf/ditchddos
BACKUP_DIR=/var/backups/ditchddos
RELEASE_FILE="$LIBDIR/release"
# The prebuilt binaries are built on Ubuntu 22.04.
MIN_GLIBC=2.35
MIN_KERNEL=6.1
# How long a restarted node has to stay up before an update counts as done.
HEALTH_SECS="${DITCHDDOS_HEALTH_SECS:-20}"
BACKUPS_KEPT=5

# The public half of the key release.yml signs SHA256SUMS with (RELEASE_SIGNING_KEY), as one
# "ssh-ed25519 AAAA..." line. While it is set, a package whose checksums it did not sign is refused.
RELEASE_SIGNERS=""

action=""
version=""
l7_only=0
force=0
prerelease=0
assume_yes=0
purge=0
verify_signature=1
package_file=""
interface=""

bold() { printf '\033[1m%s\033[0m' "$*"; }
say() { printf '\033[1m==>\033[0m %s\n' "$*"; }
warn() { printf '\033[33mwarning:\033[0m %s\n' "$*" >&2; }
die() {
	printf '\033[31merror:\033[0m %s\n' "$*" >&2
	exit 1
}

usage() {
	cat <<EOF
Usage: install.sh [ACTION] [options]

Actions (without one, a terminal gets a menu; otherwise install, or update what is installed):
  install         install DitchDDoS
  update          update an installation to the newest release (or --version)
  repair          install the installed release again, over damaged or deleted files
  uninstall       stop and remove DitchDDoS; keeps $CONFDIR unless --purge
  status          show what is installed, what runs, and the newest release

Options:
  --version TAG   use this release instead of the newest one (e.g. v1.2.0)
  --prerelease    take the newest release even when it is a pre-release (beta, rc)
  --package FILE  install from a local package (ditchddos-<tag>-linux-x86_64.tar.gz) instead of
                  downloading; its SHA256SUMS and SHA256SUMS.sig are used when they lie beside it
  --l7-only       on a new installation, install only the L7 backend, without the XDP filter
  --interface IF  on a new installation, attach the XDP filter to IF and start everything
  --purge         with uninstall: also remove $CONFDIR, the cache, the backups and the account
  --force         update or install even when the installed release is the requested one
  --no-verify-signature
                  accept a package whose checksums are not signed (a test build); not for production
  -y, --yes       answer every question with its default, and allow uninstall without asking
  --check         the same as status (older name)
  -h, --help      this help

Environment: DITCHDDOS_REPO picks another repository (owner/name). GITHUB_TOKEN (a token that can
read the repository) is needed while the repository is private. DITCHDDOS_DOWNLOAD_BASE replaces
the download URL (DITCHDDOS_DOWNLOAD_BASE/<tag>/<file>), for a mirror.

In an emergency, from the provider's console: ditchddos-off (and ditchddos-on to undo).
EOF
}

while [ $# -gt 0 ]; do
	case "$1" in
	install | update | repair | uninstall | status) action="$1"; shift ;;
	--version)
		[ $# -ge 2 ] || die "--version needs a tag"
		version="$2"
		shift 2
		;;
	--package)
		[ $# -ge 2 ] || die "--package needs a file"
		package_file="$2"
		shift 2
		;;
	--interface)
		[ $# -ge 2 ] || die "--interface needs an interface name"
		interface="$2"
		shift 2
		;;
	--l7-only) l7_only=1; shift ;;
	--force) force=1; shift ;;
	--check) action=status; shift ;;
	--prerelease) prerelease=1; shift ;;
	--purge) purge=1; shift ;;
	--no-verify-signature) verify_signature=0; shift ;;
	-y | --yes) assume_yes=1; shift ;;
	-h | --help) usage; exit 0 ;;
	*) die "unknown option $1 (see --help)" ;;
	esac
done

# --- questions ------------------------------------------------------------------------------------

# Questions go to the terminal, since `curl ... | sudo bash` gives the script as standard input.
interactive=0
if [ "$assume_yes" = 0 ] && { : </dev/tty; } 2>/dev/null; then
	interactive=1
fi

# confirm "question" y|n: the default answers when nobody is asked.
confirm() {
	local default=$2 hint="y/N" answer
	[ "$default" = y ] && hint="Y/n"
	if [ "$interactive" = 0 ]; then
		[ "$default" = y ]
		return
	fi
	while :; do
		printf '%s [%s] ' "$1" "$hint" >/dev/tty
		IFS= read -r answer </dev/tty || answer=""
		case "${answer:-$default}" in
		[yY]*) return 0 ;;
		[nN]*) return 1 ;;
		esac
	done
}

# ask "question" default: prints the answer.
ask() {
	local answer=""
	if [ "$interactive" = 1 ]; then
		printf '%s [%s]: ' "$1" "$2" >/dev/tty
		IFS= read -r answer </dev/tty || answer=""
	fi
	printf '%s\n' "${answer:-$2}"
}

# choose "question" option...: prints the number of the chosen option, 1 by default.
choose() {
	local question=$1 answer i
	shift
	if [ "$interactive" = 0 ]; then
		echo 1
		return
	fi
	printf '\n%s\n' "$question" >/dev/tty
	i=1
	for option in "$@"; do
		printf '  %d) %s\n' "$i" "$option" >/dev/tty
		i=$((i + 1))
	done
	while :; do
		printf 'Choice [1]: ' >/dev/tty
		IFS= read -r answer </dev/tty || answer=""
		answer=${answer:-1}
		if [ "$answer" -ge 1 ] 2>/dev/null && [ "$answer" -le $# ]; then
			echo "$answer"
			return
		fi
	done
}

# --- what is there ----------------------------------------------------------------------------------

fetch() {
	local extra=(--proto '=https')
	# A mirror may be plain HTTP or a local directory.
	[ -n "${DITCHDDOS_DOWNLOAD_BASE:-}" ] && extra=()
	[ -n "${GITHUB_TOKEN:-}" ] && extra+=(-H "Authorization: Bearer $GITHUB_TOKEN")
	curl -fsSL --retry 3 --connect-timeout 15 "${extra[@]}" "$@"
}

first_tag() {
	sed -n 's/^[[:space:]]*"tag_name":[[:space:]]*"\([^"]*\)".*/\1/p' | awk 'NR == 1'
}

# The newest stable release; with --prerelease, or while no stable release exists yet, the newest
# release of any kind (the API lists them newest first).
latest_tag() {
	local api="https://api.github.com/repos/$REPO/releases" tag=""
	if [ "$prerelease" = 0 ]; then
		tag="$(fetch -H "Accept: application/vnd.github+json" "$api/latest" 2>/dev/null | first_tag || true)"
	fi
	if [ -z "$tag" ]; then
		tag="$(fetch -H "Accept: application/vnd.github+json" "$api?per_page=10" 2>/dev/null | first_tag || true)"
		if [ -n "$tag" ] && [ "$prerelease" = 0 ]; then
			warn "no stable release yet; taking the newest pre-release, $tag"
		fi
	fi
	echo "$tag"
}

installed_tag() {
	if [ -r "$RELEASE_FILE" ]; then
		cat "$RELEASE_FILE"
	elif [ -x "$BINDIR/ditchddos" ] || [ -x "$BINDIR/ditchddos-xdp" ]; then
		echo "unknown"
	fi
}

xdp_units() {
	{
		systemctl list-units --all --type=service --plain --no-legend 'ditchddos-xdp@*' 2>/dev/null |
			awk '{print $1}'
		for link in "$UNITDIR"/*.wants/ditchddos-xdp@*.service "$UNITDIR"/*.requires/ditchddos-xdp@*.service; do
			[ -L "$link" ] && basename "$link"
		done
	} | sort -u
}

# Enabled units matching PATTERN that are in the failed state.
failed_units() {
	systemctl list-units --all --type=service --state=failed --plain --no-legend "$1" 2>/dev/null |
		awk '{print $1}' | while read -r unit; do
		if systemctl is-enabled --quiet "$unit" 2>/dev/null; then echo "$unit"; fi
	done
}

active_xdp_units() {
	systemctl list-units --type=service --state=active --plain --no-legend 'ditchddos-xdp@*' 2>/dev/null |
		awk '{print $1}'
}

kernel_at_least() {
	local release major minor want_major want_minor
	release=$(uname -r)
	major=${release%%.*}
	minor=${release#*.}
	minor=${minor%%[!0-9]*}
	want_major=${1%%.*}
	want_minor=${1#*.}
	[ "$major" -gt "$want_major" ] || { [ "$major" -eq "$want_major" ] && [ "$minor" -ge "$want_minor" ]; }
}

default_interface() {
	# A host without a default route has no suggestion, which must not end the script.
	{ ip -o route get 1.1.1.1 2>/dev/null || true; } | sed -n 's/.* dev \([^ ]*\).*/\1/p' | awk 'NR == 1'
}

show_status() {
	local current latest
	current="$(installed_tag)"
	echo "installed: ${current:-none}"
	if [ -z "$package_file" ]; then
		latest="$(latest_tag)"
		echo "available: ${latest:-unknown (no network or no release)}"
	fi
	[ -n "$current" ] || return 0
	if command -v systemctl >/dev/null; then
		echo "ditchddos.service: $(systemctl is-active ditchddos.service 2>/dev/null || true)" \
			"($(systemctl is-enabled ditchddos.service 2>/dev/null || echo disabled))"
		for unit in $(xdp_units); do
			echo "$unit: $(systemctl is-active "$unit" 2>/dev/null || true)" \
				"($(systemctl is-enabled "$unit" 2>/dev/null || echo disabled))"
		done
	fi
	if [ -e "$CONFDIR/emergency-off" ]; then
		echo "emergency bypass: ON (nothing is filtered; ditchddos-on ends it)"
	fi
	if [ -e "$CONFDIR/state/xdp-unavailable" ]; then
		echo "L7 runs without XDP: $(head -n1 "$CONFDIR/state/xdp-unavailable")"
	fi
}

# --- checks -------------------------------------------------------------------------------------------

check_platform() {
	[ "$(uname -s)" = Linux ] || die "DitchDDoS runs on Linux only"
	case "$(uname -m)" in
	x86_64 | amd64) ;;
	*) die "prebuilt releases are x86_64 only; on $(uname -m), build from source (see README.md)" ;;
	esac
	command -v curl >/dev/null || [ -n "$package_file" ] || die "curl is needed"
}

check_root() {
	[ "$(id -u)" -eq 0 ] || die "run as root (sudo bash install.sh)"
	command -v systemctl >/dev/null || die "systemd is needed"
}

check_glibc() {
	local glibc
	glibc="$(getconf GNU_LIBC_VERSION 2>/dev/null | awk '{print $2}')"
	if [ -n "$glibc" ] && [ "$(printf '%s\n%s\n' "$MIN_GLIBC" "$glibc" | sort -V | head -n1)" != "$MIN_GLIBC" ]; then
		die "glibc $glibc is older than $MIN_GLIBC, which the prebuilt binaries need; build from source"
	fi
}

# Minimal images often have no package index yet, so it is refreshed once before the first install.
refreshed=0
install_packages() {
	if command -v apt-get >/dev/null; then
		[ "$refreshed" = 1 ] || apt-get update -qq >/dev/null
		refreshed=1
		DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends "$@" >/dev/null
	elif command -v dnf >/dev/null; then
		dnf install -y -q "$@" >/dev/null
	elif command -v pacman >/dev/null; then
		[ "$refreshed" = 1 ] || pacman -Sy --noconfirm >/dev/null
		refreshed=1
		pacman -S --noconfirm --needed "$@" >/dev/null
	else
		return 1
	fi
}

ensure_dependencies() {
	local want_l3=$1
	if ! command -v make >/dev/null; then
		say "Installing make"
		install_packages make || die "could not install make; install it, then run this again"
	fi
	# grep reads to the end: with pipefail, an early exit would fail ldconfig with SIGPIPE.
	if [ "$want_l3" = 1 ] && ! ldconfig -p 2>/dev/null | grep 'libelf\.so\.1' >/dev/null; then
		say "Installing libelf for the XDP loader"
		if command -v apt-get >/dev/null; then
			install_packages libelf1t64 2>/dev/null || install_packages libelf1
		elif command -v pacman >/dev/null; then
			install_packages libelf
		else
			install_packages elfutils-libelf
		fi || die "could not install libelf; install it, then run this again"
	fi
	if [ "$verify_signature" = 1 ] && [ -n "$RELEASE_SIGNERS" ] && ! command -v ssh-keygen >/dev/null; then
		say "Installing ssh-keygen to check the release signature"
		if command -v apt-get >/dev/null; then
			install_packages openssh-client
		elif command -v dnf >/dev/null; then
			install_packages openssh-clients
		else
			install_packages openssh
		fi || die "could not install ssh-keygen (OpenSSH), which checks the release signature"
	fi
}

# --- download and verify ------------------------------------------------------------------------------

work=""
# An `if`, since a false test as the trap's last command would become the script's exit status.
cleanup() { if [ -n "$work" ]; then rm -rf "$work"; fi; }
trap cleanup EXIT

# A private repository serves release files only through the API, by asset id.
release_json=""
download() {
	local tag=$1 name=$2 asset
	if [ -n "${GITHUB_TOKEN:-}" ] && [ -z "${DITCHDDOS_DOWNLOAD_BASE:-}" ]; then
		if [ -z "$release_json" ]; then
			release_json="$(fetch -H "Accept: application/vnd.github+json" \
				"https://api.github.com/repos/$REPO/releases/tags/$tag")" ||
				die "could not read release $tag of $REPO"
		fi
		asset="$(printf '%s\n' "$release_json" | awk -v want="$name" '
			/"url": *"https:\/\/api\.github\.com\/repos\/.*\/releases\/assets\// {
				url = $0; sub(/.*"url": *"/, "", url); sub(/".*/, "", url)
			}
			/"name":/ { n = $0; sub(/.*"name": *"/, "", n); sub(/".*/, "", n); if (n == want) { print url; exit } }')"
		[ -n "$asset" ] || return 1
		fetch -H "Accept: application/octet-stream" -o "$work/$name" "$asset"
	else
		fetch -o "$work/$name" "${DITCHDDOS_DOWNLOAD_BASE:-https://github.com/$REPO/releases/download}/$tag/$name"
	fi
}

verify_checksums() {
	local pkg=$1
	if [ ! -f "$work/SHA256SUMS" ]; then
		[ "$verify_signature" = 0 ] || die "no SHA256SUMS for $pkg.tar.gz"
		warn "no SHA256SUMS for $pkg.tar.gz; installing it unchecked (--no-verify-signature)"
		return
	fi
	if [ "$verify_signature" = 1 ]; then
		if [ -n "$RELEASE_SIGNERS" ]; then
			[ -f "$work/SHA256SUMS.sig" ] || die "the release has no SHA256SUMS.sig, so its origin cannot be checked"
			printf 'ditchddos-release %s\n' "$RELEASE_SIGNERS" >"$work/allowed_signers"
			ssh-keygen -Y verify -f "$work/allowed_signers" -I ditchddos-release -n ditchddos-release \
				-s "$work/SHA256SUMS.sig" <"$work/SHA256SUMS" >/dev/null 2>&1 ||
				die "SHA256SUMS is not signed by the DitchDDoS release key; refusing the package"
			say "The release signature is valid"
		else
			warn "this install.sh has no release key (RELEASE_SIGNERS), so only the checksum is checked"
		fi
	else
		warn "not checking the release signature (--no-verify-signature)"
	fi
	(cd "$work" && grep " $pkg.tar.gz\$" SHA256SUMS | sha256sum -c --quiet -) ||
		die "the package does not match SHA256SUMS"
}

# Leaves the unpacked package in $src and its tag in $target.
src=""
target=""
fetch_package() {
	local pkg
	work="$(mktemp -d)"
	if [ -n "$package_file" ]; then
		[ -f "$package_file" ] || die "$package_file does not exist"
		pkg="$(basename "$package_file" .tar.gz)"
		cp "$package_file" "$work/$pkg.tar.gz"
		local dir
		dir="$(dirname "$package_file")"
		[ -f "$dir/SHA256SUMS" ] && cp "$dir/SHA256SUMS" "$work/"
		[ -f "$dir/SHA256SUMS.sig" ] && cp "$dir/SHA256SUMS.sig" "$work/"
		target="${pkg#ditchddos-}"
		target="${target%-linux-x86_64}"
		say "Using the local package $package_file ($target)"
	else
		pkg="ditchddos-$target-linux-x86_64"
		say "Downloading DitchDDoS $target"
		download "$target" "$pkg.tar.gz" || die "could not download $pkg.tar.gz of $target"
		download "$target" SHA256SUMS || die "could not download the checksums of $target"
		download "$target" SHA256SUMS.sig 2>/dev/null || rm -f "$work/SHA256SUMS.sig"
	fi
	verify_checksums "$pkg"
	# The archive's owner is the build runner, whose id means nothing here.
	tar --no-same-owner -xzf "$work/$pkg.tar.gz" -C "$work"
	src="$(find "$work" -mindepth 1 -maxdepth 1 -type d -name 'ditchddos-*' | awk 'NR == 1')"
	if [ -z "$src" ] || [ ! -f "$src/Makefile" ]; then
		die "the package has no Makefile; is it a DitchDDoS package?"
	fi
}

# --- install steps ------------------------------------------------------------------------------------

backed_up=("$BINDIR/ditchddos" "$BINDIR/ditchddos-xdp" "$LIBDIR/ditchddos_kern.o"
	"$UNITDIR/ditchddos.service" "$UNITDIR/ditchddos-xdp@.service" "$SBINDIR/ditchddos-emergency")
config_backup=""

# The binaries and units go back together: a newer unit can expect what an older binary does not do.
save_previous() {
	mkdir -p "$work/previous"
	for file in "${backed_up[@]}"; do
		if [ -e "$file" ]; then cp -p "$file" "$work/previous/"; fi
	done
}

# A copy of the configuration and state, without the IP lists feeds fetch again and the packet
# captures. A downgrade needs it, since a newer binary may write keys an older one refuses.
backup_config() {
	local current=$1 stamp
	[ -d "$CONFDIR" ] || return 0
	stamp="$(date -u +%Y%m%d-%H%M%S)"
	install -d -m 700 "$BACKUP_DIR"
	config_backup="$BACKUP_DIR/ditchddos-$current-$stamp.tar.gz"
	tar -czf "$config_backup" -C / --exclude="${CONFDIR#/}/ipsets" \
		--exclude="${CONFDIR#/}/state/captures" --exclude='*.sock' "${CONFDIR#/}" ||
		die "could not save $CONFDIR to $config_backup; nothing was changed"
	chmod 600 "$config_backup"
	say "Saved $CONFDIR to $config_backup"
	# shellcheck disable=SC2012 # the names are ours and have no spaces
	ls -1t "$BACKUP_DIR"/ditchddos-*.tar.gz 2>/dev/null | tail -n +$((BACKUPS_KEPT + 1)) | xargs -r rm -f
}

restore_previous() {
	warn "putting the previous release back"
	local saved
	for file in "${backed_up[@]}"; do
		saved="$work/previous/$(basename "$file")"
		[ -e "$saved" ] || continue
		# A copy beside it, then a rename: writing over a binary that runs fails with ETXTBSY,
		# and one file that fails must not leave the others at the new release.
		if ! { cp -p "$saved" "$file.ditchddos-restore" && mv -f "$file.ditchddos-restore" "$file"; }; then
			rm -f "$file.ditchddos-restore"
			warn "could not put $file back; copy it from $saved by hand"
		fi
	done
	if [ -n "$config_backup" ] && [ -f "$config_backup" ]; then
		local saved="$work/saved-config"
		mkdir -p "$saved"
		tar -xzf "$config_backup" -C "$saved" "${CONFDIR#/}/config.json" 2>/dev/null &&
			! cmp -s "$saved/${CONFDIR#/}/config.json" "$CONFDIR/config.json" &&
			cp -p "$saved/${CONFDIR#/}/config.json" "$CONFDIR/config.json" &&
			warn "config.json was changed by the new release and is back as it was"
	fi
	systemctl daemon-reload
	for unit in $(active_xdp_units); do
		systemctl reload "$unit" || warn "$unit did not reload the previous object"
	done
}

run_make() {
	if ! make -s -C "$src" "$@" PREFIX="$PREFIX" CONFDIR="$CONFDIR" >"$work/make.log" 2>&1; then
		cat "$work/make.log" >&2
		return 1
	fi
	grep -E 'Relinked|relink|still installed' "$work/make.log" >&2 || true
}

# Up for HEALTH_SECS without a restart, which a crash shortly after the readiness message would show.
stays_up() {
	local unit=$1 before after
	before="$(systemctl show -p NRestarts --value "$unit" 2>/dev/null || echo 0)"
	for _ in $(seq 1 "$HEALTH_SECS"); do
		sleep 1
		systemctl is-active --quiet "$unit" || return 1
	done
	after="$(systemctl show -p NRestarts --value "$unit" 2>/dev/null || echo 0)"
	[ "$before" = "$after" ]
}

show_setup_hint() {
	local token="$CONFDIR/setup-token"
	# A configuration kept from an earlier installation needs no setup.
	[ -f "$CONFDIR/config.json" ] && [ ! -e "$token" ] && return 0
	for _ in $(seq 1 15); do
		[ -s "$token" ] && break
		sleep 1
	done
	if [ -s "$token" ]; then
		echo
		say "Finish the setup in a browser:"
		journalctl -u ditchddos -n 60 --no-pager -o cat 2>/dev/null | grep -iE 'setup|fingerprint' | tail -n 4 || true
		echo "  setup token: $(cat "$token")"
	fi
}

# --- actions ------------------------------------------------------------------------------------------

do_install() {
	local current want_l3=1 start_now=0 attach=""
	current="$(installed_tag)"
	# Over an installation, the update path keeps a copy of the configuration and can roll back.
	if [ -n "$current" ]; then
		say "DitchDDoS $current is already installed"
		do_update
		return
	fi
	check_glibc

	if [ "$l7_only" = 1 ]; then
		want_l3=0
	elif ! kernel_at_least "$MIN_KERNEL"; then
		warn "kernel $(uname -r) is older than $MIN_KERNEL, which the XDP filter needs"
		want_l3=0
	elif [ "$interactive" = 1 ]; then
		case "$(choose "What to install?" \
			"both layers: the XDP filter (L3/L4) and the L7 backend (recommended)" \
			"only L7, without XDP (behind a load balancer, or without a kernel for XDP)")" in
		2) want_l3=0 ;;
		esac
	fi

	if [ -z "$version" ] && [ -z "$package_file" ] && [ "$interactive" = 1 ] && [ "$prerelease" = 0 ]; then
		if [ "$(choose "Which release?" "the newest stable release" "the newest pre-release (beta, rc)")" = 2 ]; then
			prerelease=1
		fi
	fi
	if [ -z "$package_file" ]; then
		target="${version:-$(latest_tag)}"
		[ -n "$target" ] || die "could not find a release of $REPO"
	fi

	if [ -n "$interface" ]; then
		if [ "$want_l3" = 1 ]; then
			attach="$interface"
		elif [ "$l7_only" = 1 ]; then
			die "--interface needs the XDP filter, which --l7-only leaves out"
		else
			# Automation passes the same flags to every host; one with an old kernel still gets L7.
			warn "this kernel cannot run the XDP filter, so only L7 is installed and --interface $interface is not used"
		fi
		start_now=1
	elif [ "$interactive" = 1 ]; then
		if [ "$want_l3" = 1 ]; then
			local suggested
			suggested="$(default_interface)"
			echo
			local names="" link
			for link in /sys/class/net/*; do
				[ "${link##*/}" = lo ] || names="$names ${link##*/}"
			done
			echo "Interfaces:$names"
			attach="$(ask "Attach the XDP filter to which interface? (empty: not now)" "${suggested:-}")"
			if [ -n "$attach" ] && [ ! -e "/sys/class/net/$attach" ]; then
				die "there is no interface $attach"
			fi
		fi
		confirm "Start DitchDDoS when the installation is done?" y && start_now=1
	fi

	if [ -n "$attach" ]; then
		echo
		echo "$(bold "Before the filter attaches"): keep the provider's console (VNC, serial) within reach."
		echo "If you lose access, log in there and run $(bold ditchddos-off): it turns every filter off"
		echo "at once and keeps them off across reboots, until $(bold ditchddos-on)."
		confirm "Continue?" y || die "stopped; nothing was installed"
	fi

	ensure_dependencies "$want_l3"
	fetch_package
	save_previous
	say "Installing DitchDDoS $target"
	if [ "$want_l3" = 1 ]; then run_make install-l3 || die "make install-l3 failed"; fi
	run_make install-l7 || die "make install-l7 failed"
	systemctl daemon-reload
	mkdir -p "$LIBDIR"
	echo "$target" >"$RELEASE_FILE"
	say "Installed DitchDDoS $target"

	if [ "$start_now" = 1 ]; then
		if [ -n "$attach" ]; then
			say "Attaching the XDP filter to $attach"
			if ! systemctl enable --now "ditchddos-xdp@$attach.service"; then
				warn "the filter did not attach; L7 runs without it (journalctl -u ditchddos-xdp@$attach)"
			fi
		fi
		say "Starting ditchddos"
		systemctl enable --now ditchddos.service || die "ditchddos did not start (journalctl -u ditchddos)"
		show_setup_hint
	else
		cat <<EOF

Next steps:
EOF
		[ "$want_l3" = 1 ] && cat <<EOF
  1. Attach the XDP filter to the uplink interface (see 'ip route get 1.1.1.1'):
       systemctl enable --now ditchddos-xdp@${attach:-eth0}
     Keep the provider's console within reach. If you lose access, run ditchddos-off there.
EOF
		cat <<EOF
  2. Start the backend and finish the setup in the browser:
       systemctl enable --now ditchddos
       journalctl -u ditchddos     # the setup URL and its certificate fingerprint
       cat $CONFDIR/setup-token
EOF
	fi
}

do_update() {
	local current want_l3=0 want_l7=0 was_active=0
	current="$(installed_tag)"
	[ -n "$current" ] || die "DitchDDoS is not installed; use install"
	check_glibc
	if [ -z "$package_file" ]; then
		target="${version:-$(latest_tag)}"
		[ -n "$target" ] || die "could not find a release of $REPO"
		if [ "$current" = "$target" ] && [ "$force" = 0 ]; then
			say "DitchDDoS $current is installed and up to date"
			return
		fi
	fi
	# Any file of a layer counts, so that repair puts back one that was deleted.
	if [ -e "$BINDIR/ditchddos-xdp" ] || [ -e "$LIBDIR/ditchddos_kern.o" ] ||
		[ -e "$UNITDIR/ditchddos-xdp@.service" ]; then
		want_l3=1
	fi
	if [ -e "$BINDIR/ditchddos" ] || [ -e "$UNITDIR/ditchddos.service" ]; then
		want_l7=1
	fi
	if [ -e "$CONFDIR/emergency-off" ]; then
		warn "the emergency bypass is on and stays on after the update (ditchddos-on ends it)"
	fi
	if [ "$interactive" = 1 ]; then
		echo
		echo "Update DitchDDoS from $current to ${target:-the package in $package_file}."
		echo "A copy of $CONFDIR goes to $BACKUP_DIR first; a failed start puts $current back."
		confirm "Update now?" y || die "stopped; nothing was changed"
	fi

	ensure_dependencies "$want_l3"
	fetch_package
	if [ "$current" = "$target" ] && [ "$force" = 0 ] && [ -n "$package_file" ]; then
		say "DitchDDoS $current is installed and up to date (use --force to install it again)"
		return
	fi
	backup_config "$current"
	save_previous

	say "Installing DitchDDoS $target"
	local relinked=0
	if [ "$want_l3" = 1 ]; then
		if ! run_make install-l3; then
			restore_previous
			die "make install-l3 failed; the previous release is back"
		fi
		grep -q '^Relinked' "$work/make.log" && relinked=1
	fi
	if [ "$want_l7" = 1 ] && ! run_make install-l7; then
		restore_previous
		die "make install-l7 failed; the previous release is back"
	fi
	systemctl daemon-reload

	# An update has to start from a configuration the new binary accepts; a node still waiting for
	# its first-run setup has none yet.
	if [ "$want_l7" = 1 ] && [ -f "$CONFDIR/config.json" ]; then
		say "Checking the configuration with the new binary"
		if ! "$BINDIR/ditchddos" --base-dir "$CONFDIR" check-config; then
			restore_previous
			die "the configuration does not pass the new release's checks; nothing was restarted"
		fi
	fi

	# Reload swaps the XDP program in place, without the gap a restart would leave.
	if [ "$want_l3" = 1 ]; then
		for unit in $(active_xdp_units); do
			say "Reloading $unit"
			systemctl reload "$unit" || warn "$unit did not reload; check journalctl -u $unit"
		done
		# An enabled unit that failed was meant to run, as when an older object was refused by the
		# kernel; one that is only stopped was stopped on purpose and stays so.
		for unit in $(failed_units 'ditchddos-xdp@*'); do
			say "Starting $unit, which had failed"
			systemctl start "$unit" || warn "$unit still fails; check journalctl -u $unit"
		done
	fi

	local restart_l7=0
	if [ "$want_l7" = 1 ] && systemctl is-active --quiet ditchddos; then
		restart_l7=1
	elif [ "$want_l7" = 1 ] && [ -n "$(failed_units ditchddos.service)" ]; then
		say "ditchddos had failed; starting the new release"
		restart_l7=1
	elif [ "$want_l7" = 1 ] && [ "$relinked" = 1 ] && systemctl is-enabled --quiet ditchddos 2>/dev/null; then
		# Under the old Requires= link a filter that failed kept L7 from starting at all.
		say "ditchddos is enabled but could not start under the old unit links; starting it"
		restart_l7=1
	fi
	if [ "$restart_l7" = 1 ]; then
		was_active=1
		say "Restarting ditchddos and watching it for $HEALTH_SECS seconds"
		if ! systemctl restart ditchddos || ! stays_up ditchddos; then
			journalctl -u ditchddos -n 20 --no-pager >&2 || true
			restore_previous
			systemctl restart ditchddos || true
			die "the new release did not stay up; $current is back (journalctl -u ditchddos)"
		fi
	fi

	mkdir -p "$LIBDIR"
	echo "$target" >"$RELEASE_FILE"
	say "Updated DitchDDoS from $current to $target"
	[ "$was_active" = 1 ] || say "ditchddos was not running, so it was not started"
	[ -z "$config_backup" ] || say "The configuration before the update: $config_backup"
}

do_uninstall() {
	local current
	current="$(installed_tag)"
	if [ -z "$current" ] && [ ! -e "$UNITDIR/ditchddos.service" ] && [ ! -d "$CONFDIR" ]; then
		say "DitchDDoS is not installed"
		return
	fi
	if [ "$interactive" = 1 ]; then
		echo
		echo "This stops DitchDDoS, detaches the XDP filter and removes the binaries and units."
		confirm "Remove DitchDDoS ${current:-}?" n || die "stopped; nothing was removed"
		if [ "$purge" = 0 ]; then
			confirm "Also remove $CONFDIR (configuration, certificates, keys), the cache, the backups and the ditchddos account?" n &&
				purge=1
		fi
		if [ "$purge" = 1 ]; then
			confirm "$(bold "Delete $CONFDIR for good")? There is no undo" n || purge=0
		fi
	elif [ "$assume_yes" = 0 ]; then
		die "uninstall without a terminal needs --yes"
	fi

	say "Stopping DitchDDoS"
	systemctl disable --now ditchddos.service 2>/dev/null || true
	for unit in $(xdp_units); do
		systemctl disable --now "$unit" 2>/dev/null || true
	done
	if [ -x "$BINDIR/ditchddos-xdp" ] && [ -d "$PIN_DIR" ]; then
		"$BINDIR/ditchddos-xdp" detach >/dev/null 2>&1 || true
	fi
	# The maps hold bans and lists nothing else reads once the filter is gone.
	if [ -d "$PIN_DIR" ]; then
		rm -rf -- "$PIN_DIR"
	fi
	rm -rf -- /run/ditchddos-xdp
	# A later installation must not come back unfiltered because of an old emergency switch.
	rm -f -- "$CONFDIR/emergency-off"

	say "Removing the binaries and units"
	rm -f -- "$BINDIR/ditchddos" "$BINDIR/ditchddos-xdp" "$UNITDIR/ditchddos.service" \
		"$UNITDIR/ditchddos-xdp@.service" /etc/sysusers.d/ditchddos.conf \
		"$SBINDIR/ditchddos-emergency" "$SBINDIR/ditchddos-off" "$SBINDIR/ditchddos-on"
	if [ -d "$LIBDIR" ]; then
		rm -f -- "$LIBDIR/ditchddos_kern.o" "$LIBDIR/release"
		rmdir -- "$LIBDIR" 2>/dev/null || warn "$LIBDIR holds other files and was kept"
	fi
	systemctl daemon-reload
	systemctl reset-failed 'ditchddos*' 2>/dev/null || true

	if [ "$purge" = 1 ]; then
		say "Removing $CONFDIR, the cache, the backups and the account"
		rm -rf -- "$CONFDIR" /var/cache/ditchddos "$BACKUP_DIR"
		if getent passwd ditchddos >/dev/null; then
			userdel ditchddos 2>/dev/null || warn "could not remove the ditchddos account"
		fi
		if getent group ditchddos >/dev/null; then
			groupdel ditchddos 2>/dev/null || true
		fi
	else
		say "Kept $CONFDIR and the ditchddos account; a new installation picks them up"
	fi
	if [ -d "$UNITDIR/ditchddos.service.d" ]; then
		warn "kept your drop-ins in $UNITDIR/ditchddos.service.d"
	fi
	say "DitchDDoS is removed"
}

menu() {
	local current
	current="$(installed_tag)"
	echo
	echo "$(bold DitchDDoS) installer for $(uname -n)"
	if [ -n "$current" ]; then
		echo "Installed: $current"
		case "$(choose "What do you want to do?" \
			"update to the newest release" \
			"show the status" \
			"repair: install $current again" \
			"uninstall" \
			"quit")" in
		1) action=update ;;
		2) action=status ;;
		3) action=repair ;;
		4) action=uninstall ;;
		*) exit 0 ;;
		esac
	else
		echo "Not installed."
		case "$(choose "What do you want to do?" "install" "show the newest release" "quit")" in
		1) action=install ;;
		2) action=status ;;
		*) exit 0 ;;
		esac
	fi
}

# --- main ---------------------------------------------------------------------------------------------

check_platform
if [ -z "$action" ]; then
	if [ "$interactive" = 1 ]; then
		menu
	elif [ -n "$(installed_tag)" ]; then
		action=update
	else
		action=install
	fi
fi

case "$action" in
status) show_status ;;
install)
	check_root
	do_install
	;;
update)
	check_root
	do_update
	;;
repair)
	check_root
	current="$(installed_tag)"
	[ -n "$current" ] || die "DitchDDoS is not installed; use install"
	[ -n "$version" ] || [ "$current" = unknown ] || version="$current"
	force=1
	do_update
	;;
uninstall)
	check_root
	do_uninstall
	;;
esac
