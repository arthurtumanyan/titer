#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
# FreeBSD, as root, around a reboot of the host with the package installed and titer_enable=YES:
# tests/freebsd/test_boot.sh prepare (a file is put in /var/run/titer and the boot time kept), then a reboot, then
# tests/freebsd/test_boot.sh check: the host booted again, /var/run/titer was emptied (cleanvar) and made again by the
# rc(8) script with titer_user's owner and mode 750, the service runs (the pid file daemon(8)'s, root's), titer serves
# its control socket.
S=/var/db/titer-boot-test
pass=0 fail=0
chk() { d=$1; shift; if "$@"; then pass=$((pass+1)); echo "ok   $d"; else fail=$((fail+1)); echo "FAIL $d"; fi; }
[ "$(id -u)" = 0 ] || { echo "test_boot.sh: run as root"; exit 2; }
U=$(sysrc -n titer_user 2>/dev/null); U=${U:-titer}
case "$1" in
prepare)
	[ -d /var/run/titer ] || { echo "test_boot.sh: /var/run/titer missing (titer not started)"; exit 2; }
	touch /var/run/titer/stale-boot-check
	sysctl -n kern.boottime | sed 's/.* sec = \([0-9]*\).*/\1/' > $S
	echo "test_boot.sh: prepared; reboot, then: test_boot.sh check"
	;;
check)
	[ -f $S ] || { echo "test_boot.sh: not prepared"; exit 2; }
	b0=$(cat $S); b1=$(sysctl -n kern.boottime | sed 's/.* sec = \([0-9]*\).*/\1/')
	chk "the host booted again since prepare" [ "$b1" != "$b0" ]
	chk "/var/run/titer emptied at boot (the file of prepare is gone)" [ ! -e /var/run/titer/stale-boot-check ]
	chk "/var/run/titer made again: $U's, mode 750" eval '[ "$(stat -f "%Su %Sg %Lp" /var/run/titer)" = "$U $U 750" ]'
	chk "service titer status: running" eval 'service titer status | grep -q "is running as pid"'
	chk "the pid file is daemon(8)'s, root's, mode 600" eval '[ "$(stat -f "%Su %Lp" /var/run/titer.pid)" = "root 600" ]'
	chk "titer answers on its control socket" eval 'su -m $U -c "titerctl status" >/dev/null 2>&1'
	rm -f $S
	echo "test_boot.sh: $pass passed, $fail failed"
	[ $fail = 0 ]
	;;
*) echo "usage: test_boot.sh prepare | check"; exit 2 ;;
esac
