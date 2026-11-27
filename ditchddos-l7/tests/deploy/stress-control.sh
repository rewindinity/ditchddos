#!/usr/bin/bash
# Switches the attacker guest of stress-test.sh may throw on the target, through stress-control.py.
nic=$(cat /run/nic)
case $1 in
	xdp-reload) systemctl reload "ditchddos-xdp@$nic" && echo "xdp reloaded" ;;
	l7-reload) systemctl reload ditchddos && echo "l7 reloaded" ;;
	l7-restart) systemctl restart ditchddos && echo "l7 restarted" ;;
	origin-stop) kill "$(cat /run/origin.pid)" && echo "origin stopped" ;;
	origin-start)
		setsid python3 /opt/ditchddos/test/stress-origin.py 127.0.0.1 8081 /run/origin.count \
			</dev/null >/dev/null 2>&1 &
		echo $! >/run/origin.pid
		echo "origin started"
		;;
	# Every phase starts from no bans and no Under Attack switch, so that none inherits another's.
	reset)
		for preset in ditchddos ratelimit; do ditchddos-xdp flush "$preset" >/dev/null 2>&1; done
		timeout 10 ditchddos --base-dir /etc/ditchddos under-attack auto >/dev/null 2>&1
		echo "reset"
		;;
	bans) curl -s --max-time 2 http://127.0.0.1:9100/metrics |
		awk '/^ditchddos_bans_active/ { s += $2 } END { print s + 0 }' ;;
	done) touch /run/done && echo "done" ;;
	*) echo "unknown"; exit 1 ;;
esac
