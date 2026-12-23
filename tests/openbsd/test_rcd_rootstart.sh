#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
# OpenBSD, as root: the rc.d script (packaging/openbsd/titer.rc as /etc/rc.d/titer_rstest) starts titer as root when
# titer.conf has it bind a port below 1024, and titer switches to _titer. usage: doas sh
# tests/openbsd/test_rcd_rootstart.sh [TREE]; TREE: a built tree (titer). The script, titer and a titer-supervise
# built for them are installed in $D with their paths; no pf rule and no live service is touched.
# Checked: a listener on 127.0.0.1:599 and 'user _titer': rcctl start serves it, titer runs as _titer and the
# supervisor as root, rcctl check, reload (titer goes on) and stop find them; the same without 'user': the start is
# refused with the reason in syslog; a port above 1023: the supervisor runs as _titer as before; titer started as
# root with TITER_SERVICE_USER=_titer refuses a titer.conf naming another user (titer -t), and titer system
# needs-root answers 0, 1 and 2. Root binds and nothing else (a helper titer forks before it switches to _titer
# for good, ended once titer serves): a titer.conf of _titer naming a pid_file of root's
# and an access_log in a directory of root's has the start fail with both untouched; a process of _titer with the
# supervisor's command line is not taken for the service started as root (rcctl check).
set -u
T=$(cd "${1:-.}" && pwd)
D=/var/titer-rstest
U=_titer
P=599
pass=0 fail=0
chk() { d=$1; shift; if "$@"; then pass=$((pass+1)); echo "ok   $d"; else fail=$((fail+1)); echo "FAIL $d"; fi; }
within() { n=$1; shift; while [ "$n" -gt 0 ]; do "$@" && return 0; sleep 0.1; n=$((n-1)); done; "$@"; }
[ "$(id -u)" = 0 ] || { echo "test_rcd_rootstart.sh: run as root"; exit 2; }
netstat -an -f inet | grep -q "127.0.0.1.$P .*LISTEN" && { echo "test_rcd_rootstart.sh: 127.0.0.1:$P is in use"; exit 2; }
cleanup() {
	/etc/rc.d/titer_rstest stop >/dev/null 2>&1
	pkill -xf "$D/titer-supervise -c $D/rstest.conf" 2>/dev/null
	pkill -xf "$D/titer -c $D/rstest.conf" 2>/dev/null
	[ -n "${DECOY:-}" ] && pkill -U $U -xf "$D/titer-supervise -c $D/rstest.conf" 2>/dev/null
	rm -f /etc/rc.d/titer_rstest /var/run/titer_rstest.user; rm -rf $D
}
trap cleanup EXIT
trap 'exit 1' INT TERM
rm -rf $D; mkdir -p $D/run; chmod 755 $D; chown $U:$U $D/run
install -m 755 "$T/titer" $D/titer || exit 2
cc -std=c11 -O2 -DTITER_BIN="\"$D/titer\"" -o $D/titer-supervise "$T/src/supervise/titer-supervise.c" || exit 2
sed -e "s,/usr/local/sbin/,$D/,g" -e "s,/etc/titer/,$D/,g" "$T/packaging/openbsd/titer.rc" > $D/titer.rc
install -m 555 $D/titer.rc /etc/rc.d/titer_rstest

conf() {        # PORT [USER [PIDFILE [EXTRA]]]
	{ echo "listen 127.0.0.1:$1 proxy"; [ -n "${2:-}" ] && echo "user $2"
	  echo "pid_file ${3:-$D/run/titer.pid}"; echo "admin_socket $D/run/ctl.sock"; [ -n "${4:-}" ] && echo "$4"; } \
	    > $D/rstest.conf
	chown $U:$U $D/rstest.conf; chmod 640 $D/rstest.conf
}
tpid() { pgrep -U $U -xf "$D/titer -c $D/rstest.conf"; }
spid() { pgrep -U "$1" -xf "$D/titer-supervise -c $D/rstest.conf"; }
bound() { netstat -an -f inet | grep -q "127.0.0.1.$1 .*LISTEN"; }
nr() { su -s /bin/sh $U -c "$D/titer system needs-root -c $D/rstest.conf" >/dev/null 2>&1; echo $?; }
gone() { [ -z "$(tpid)" ] && [ -z "$(spid root)" ] && [ -z "$(spid $U)" ]; }

conf $P $U
chk "titer system needs-root: 0 for port $P with user $U" eval '[ "$(nr)" = 0 ]'
/etc/rc.d/titer_rstest -f start >/dev/null 2>&1
chk "rcctl start: 127.0.0.1:$P bound, titer runs as $U" within 50 eval 'bound $P && [ -n "$(tpid)" ]'
chk "the supervisor runs as root" eval '[ -n "$(spid root)" ]'
chk "titer itself runs as $U, not root" eval '[ -z "$(pgrep -U root -xf "$D/titer -c $D/rstest.conf")" ]'
chk "the helper of root's that bound the port has ended: no process of root under the supervisor but none" \
	eval '[ -z "$(pgrep -U root -P "$(spid root)")" ] && [ -z "$(pgrep -P "$(tpid)")" ]'
chk "rcctl check finds the service" eval '/etc/rc.d/titer_rstest check >/dev/null 2>&1'
t0=$(tpid)
/etc/rc.d/titer_rstest reload >/dev/null 2>&1
sleep 0.5
chk "rcctl reload: the same titer goes on, the port bound" eval '[ "$(tpid)" = "$t0" ] && bound $P'
/etc/rc.d/titer_rstest stop >/dev/null 2>&1
chk "rcctl stop ends the supervisor and titer" within 50 gone

printf '#include <unistd.h>\nint main(void) { sleep(30); return 0; }\n' > $D/decoy.c
cc -o $D/decoy $D/decoy.c || exit 2
DECOY=1
su -s /bin/sh $U -c "python3 -c 'import os; os.execv(\"$D/decoy\", [\"$D/titer-supervise\", \"-c\", \"$D/rstest.conf\"])' >/dev/null 2>&1 &"
sleep 0.5
chk "a process of $U with the supervisor's command line is not taken for the service (rcctl check fails)" \
	eval '[ -n "$(spid $U)" ] && ! /etc/rc.d/titer_rstest check >/dev/null 2>&1'
pkill -U $U -xf "$D/titer-supervise -c $D/rstest.conf"

echo "root data" > $D/rootfile; chmod 644 $D/rootfile
conf $P $U $D/rootfile "access_log $D/newlog"
/etc/rc.d/titer_rstest -f start >/dev/null 2>&1
sleep 1
chk "a pid_file of root's and an access_log in root's directory named by titer.conf: untouched, nothing made" \
	eval '[ "$(cat $D/rootfile)" = "root data" ] && [ ! -e $D/newlog ] && [ -z "$(tpid)" ]'
/etc/rc.d/titer_rstest stop >/dev/null 2>&1
within 30 gone

conf $P
chk "titer system needs-root: 2 for port $P without user" eval '[ "$(nr)" = 2 ]'
n0=$(grep -c "titer_rstest.*needs-root.*port $P is below 1024" /var/log/daemon)
/etc/rc.d/titer_rstest -f start >/dev/null 2>&1; rc=$?
sleep 0.5
chk "rcctl start without user: refused, nothing runs" eval '[ $rc != 0 ] && gone'
chk "the reason in syslog (daemon, tag titer_rstest)" \
	eval '[ "$(grep -c "titer_rstest.*needs-root.*port $P is below 1024" /var/log/daemon)" -gt "$n0" ]'

conf 18599 $U
chk "titer system needs-root: 1 for port 18599" eval '[ "$(nr)" = 1 ]'
/etc/rc.d/titer_rstest -f start >/dev/null 2>&1
chk "port 18599: served, the supervisor runs as $U as before" within 50 eval 'bound 18599 && [ -n "$(spid $U)" ] && [ -z "$(spid root)" ]'
/etc/rc.d/titer_rstest stop >/dev/null 2>&1
chk "rcctl stop ends it" within 50 gone

conf $P daemon
chk "titer -t as root with TITER_SERVICE_USER=$U and 'user daemon': refused" \
	eval '! env TITER_SERVICE_USER=$U $D/titer -t -c $D/rstest.conf >/dev/null 2>&1'
conf $P $U
chk "titer -t as root with TITER_SERVICE_USER=$U and 'user $U': accepted" \
	eval 'env TITER_SERVICE_USER=$U $D/titer -t -c $D/rstest.conf >/dev/null 2>&1'

echo "test_rcd_rootstart: $pass passed, $fail failed"
[ $fail = 0 ]
