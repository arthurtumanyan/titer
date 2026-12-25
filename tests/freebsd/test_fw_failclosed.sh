#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
# FreeBSD, as root: the start of a service whose configuration holds another error, with `firewall yes`, fails closed
# (the owner's decision of 24 December 2026 on high firewall listener ports, option a: the apply runs before the check). The rc(8)
# script packaging/freebsd/titer.rc (or RC) is copied with the test's paths (titer, its configuration, the run
# directory and pid file below /var/run/fwfc-test) and started with `onestart` in the vnet jail r, so that its
# titer_precmd runs in its own order; jail c is the client (10.99.1.2), jail s the server (10.99.2.2:80), r routes
# between them with its own pf ('anchor "titer"', 'pass all'). The journal is TITER_JOURNAL in the test's directory:
# the host's pf, forwarding and journal are never touched. The configuration holds a transparent listener on port 299
# with `firewall yes` and a list whose file does not exist: titer system apply --start accepts it, titer -t refuses it.
# Checked, by what the client and the server observe: the apply runs before the check and loads the rdr-to of ports
# 80 and 443 to port 299; the start fails at the check, naming the list, and titer does not run (nothing listens on
# 299, no pid file); a client's connection to port 80 of the server is refused and the server sees none (never passed
# around titer); titer system undo empties the anchor and the same connection reaches the server again.
# usage: doas sh tests/freebsd/test_fw_failclosed.sh [TITER [RC]]
set -u
top=$(cd "$(dirname "$0")/../.." && pwd)
T=${1:-./titer}; case $T in /*) ;; *) T=$PWD/$T;; esac
RC=${2:-$top/packaging/freebsd/titer.rc}; case $RC in /*) ;; *) RC=$PWD/$RC;; esac
D=/var/run/fwfc-test     # not below a /var/run/titer prefix: the rc copy rewrites that
[ "$(id -u)" = 0 ] || { echo "test_fw_failclosed.sh: run as root"; exit 2; }
"$T" -V 2>/dev/null | grep -qw firewall || { echo "test_fw_failclosed.sh: $T has no feature firewall"; exit 77; }
rm -rf $D; mkdir -p $D/etc; chmod 755 $D $D/etc
E0= E1=
cleanup() {
    [ -s $D/srv.pid ] && kill "$(cat $D/srv.pid)" 2>/dev/null
    jexec r env TITER_JOURNAL=$D/changes.json $D/titer system undo >/dev/null 2>&1
    for i in $E0 $E1; do jexec r ifconfig $i destroy 2>/dev/null || ifconfig $i destroy 2>/dev/null; done
    jail -r c r s 2>/dev/null
    rm -rf $D
}
trap cleanup EXIT
kldload -n pf if_epair
E0=$(ifconfig epair create); E1=$(ifconfig epair create); B0=${E0%a}b; B1=${E1%a}b
jail -c name=r persist vnet vnet.interface=$E0 vnet.interface=$E1 path=/ host.hostname=r
jail -c name=c persist vnet vnet.interface=$B0 path=/ host.hostname=c
jail -c name=s persist vnet vnet.interface=$B1 path=/ host.hostname=s
jexec r ifconfig lo0 inet 127.0.0.1/8 up
jexec r ifconfig $E0 inet 10.99.1.1/24 up; jexec r ifconfig $E1 inet 10.99.2.1/24 up
jexec r sysctl -q net.inet.ip.forwarding=1 >/dev/null
jexec c ifconfig $B0 inet 10.99.1.2/24 up; jexec c route -q add default 10.99.1.1
jexec s ifconfig $B1 inet 10.99.2.2/24 up; jexec s route -q add default 10.99.2.1
printf 'anchor "titer"\npass all\n' > $D/pf.conf; jexec r pfctl -q -f $D/pf.conf; jexec r pfctl -q -e 2>/dev/null
: > $D/server.log
jexec s sh -c "while :; do printf 'HTTP/1.0 200 OK\r\nContent-Length: 6\r\n\r\nhello\n' | nc -N -l 10.99.2.2 80 >/dev/null && echo conn >> $D/server.log; done" >/dev/null 2>&1 &
echo $! > $D/srv.pid

cp "$T" $D/titer; chmod 755 $D/titer
# the rc script with the test's paths: its own titer, configuration, run directory and pid file; the profile fctest
sed -e "s|/usr/local/sbin/titer-supervise|$D/titer-supervise|g" -e "s|/usr/local/sbin/titer|$D/titer|g" \
    -e "s|/usr/local/etc/titer/|$D/etc/|g" -e "s|/usr/local/etc/rc.d/titer|$D/rc.titer|g" \
    -e "s|/var/run/titer|$D/run|g" "$RC" > $D/rc.titer
chmod 755 $D/rc.titer
cat > $D/etc/fctest.conf <<C
listen 0.0.0.0:299 transparent name=lan
user titer
firewall yes
firewall_interfaces $E0
firewall_ports 80 443
default allow
list nowhere $D/no-such-list.txt
error_log syslog
access_log off
C
chmod 644 $D/etc/fctest.conf
J="env TITER_JOURNAL=$D/changes.json"
pass=0 fail=0
ck() { if [ "$2" = 1 ]; then pass=$((pass + 1)); echo "ok   $1"; else fail=$((fail + 1)); echo "FAIL $1"; [ -n "${3:-}" ] && printf '%s\n' "$3" | sed 's/^/     /' | head -8; fi; }
rules() { jexec r pfctl -a titer -sr 2>/dev/null; }
conns() { wc -l < $D/server.log | tr -d ' '; }
get() { jexec c fetch -q -T 5 -o - http://10.99.2.2/ 2>&1; }
waitconns() { i=0; while [ "$(conns)" -lt "$1" ] && [ $i -lt 30 ]; do i=$((i + 1)); sleep 0.1; done; }

pre=$(awk '/^titer_precmd\(\)/ { on = 1 } on && /^}/ { exit } on' $D/rc.titer)
a=$(printf '%s\n' "$pre" | grep -n 'system apply' | head -1 | cut -d: -f1)
t=$(printf '%s\n' "$pre" | grep -n 'titer_configtest' | head -1 | cut -d: -f1)
ck "titer_precmd of the rc script runs the apply and the check" "$([ -n "$a" ] && [ -n "$t" ] && echo 1)" "$pre"
i=0; until jexec c nc -z -w 1 10.99.2.2 80 2>/dev/null || [ $i -ge 20 ]; do i=$((i + 1)); sleep 0.2; done
waitconns 1; n0=$(conns)
out=$(get)
waitconns $((n0 + 1))
ck "before the start a client's connection reaches the server" "$([ "$out" = hello ] && [ "$(conns)" = $((n0 + 1)) ] && echo 1)" "$out"

m0=$(wc -l < /var/log/messages)
out=$(jexec r $J sh $D/rc.titer onestart fctest 2>&1); rc=$?
sleep 0.5
log=$(tail -n +$((m0 + 1)) /var/log/messages | grep 'titer')
ck "the start fails" "$([ $rc != 0 ] && echo 1)" "$out"
ck "the apply ran before the check, as titer_precmd orders them" "$([ -n "$a" ] && [ -n "$t" ] && [ "$a" -lt "$t" ] && echo 1)" "$pre"
ck "the apply (--start) loaded the rdr-to of ports 80 and 443 to the listener's port 299" \
    "$(rules | grep -q 'port = http .*rdr-to 127.0.0.1 port 299' && rules | grep -q 'port = https .*rdr-to 127.0.0.1 port 299' && echo 1)" "$(rules)"
ck "the check fails, naming the list, and the start ends there" \
    "$(printf '%s\n%s\n' "$out" "$log" | grep -q 'no-such-list.txt' && echo 1)" "$out$log"
ck "titer does not run: nothing listens on port 299, no pid file" \
    "$(! jexec r sockstat -4 -l -p 299 | grep -q ':299 ' && [ ! -e $D/run-fctest.pid ] && echo 1)" "$(jexec r sockstat -4 -l -p 299)"
n1=$(conns)
out=$(get)
sleep 0.5
ck "a client's connection to port 80 of the server is refused, not answered" "$([ "$out" != hello ] && echo 1)" "$out"
ck "... and the server saw no connection: the traffic is refused, never passed around titer" "$([ "$(conns)" = "$n1" ] && echo 1)" "$(conns) $n1"
out=$(jexec r $J $D/titer system undo 2>&1); rc=$?
ck "titer system undo empties the anchor" "$([ $rc = 0 ] && [ -z "$(rules)" ] && echo 1)" "$out"
n2=$(conns)
out=$(get)
waitconns $((n2 + 1))
ck "afterwards the same connection reaches the server again" "$([ "$out" = hello ] && [ "$(conns)" = $((n2 + 1)) ] && echo 1)" "$out"
echo "test_fw_failclosed: $pass passed, $fail failed"
[ "$fail" = 0 ]
