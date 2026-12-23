#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
# OpenBSD, as root: titer-opener(8) of a test build (make PF_ANCHOR_TEST=titer-test: its
# directory /var/run/titer-test-opener). The requests of tests/openbsd/opener_cases.py as _titer: HELLO and the ports
# of -p, reply sockets of foreign addresses (IPv4, IPv6) bound and connected as asked, every refusal of an address of
# this machine (any rdomain), a broadcast, a reserved or scoped address, a prefix of -x, a port outside -p, a bad
# peer; a request carrying a descriptor; the rate; malformed records closing the connection; then a connection
# without HELLO, the slots of -n, another user (getpeereid), root; a second opener refused by the lock; the
# opener's pledge (no file opened after the start); its guard in the pf anchor titer-test-opener: no start without
# the anchor in the main ruleset, the rules loaded, and a socket its holder connected again (OpenBSD then binds it to
# this machine's address with the same port) refused both ways. pair0/pair1 (10.99.1.0/24, fd99:1::/64, client in
# rdomain 11) give the peers a route. The main ruleset is a copy of /etc/pf.conf with the anchor added, loaded again
# without it at the end; the host's anchor titer is compared before and after.
# tests/openbsd/test_opener.sh [OPENER]   (OPENER: the built titer-opener, default ./titer-opener)
set -u
O=${1:-./titer-opener}; case $O in /*) ;; *) O=$PWD/$O;; esac
H=$(cd "$(dirname "$0")" && pwd)
D=/var/run/titer-test-opener
fail=0
ck() { if [ "$2" = 1 ]; then echo "ok   $1"; else echo "FAIL $1"; fail=1; fi; }
P1=
A=titer-test-opener
live() { pfctl -a titer -sr 2>/dev/null | sha256; }
LIVE0=$(live)
cleanup() { [ -n "$P1" ] && kill $P1 2>/dev/null; pkill -f "$O -u" 2>/dev/null; sleep 0.3
            [ -s /tmp/opener-pf.main0 ] && pfctl -q -f /tmp/opener-pf.main0
            pfctl -q -a $A -F rules 2>/dev/null
            for v in 0 11; do pfctl -q -V $v -k 10.99.0.0/16 2>/dev/null; done
            for i in pair1 pair0 lo11; do ifconfig $i destroy 2>/dev/null; done
            rm -rf $D /tmp/opener_cases.py /tmp/opener-pf.main0 /tmp/opener-pf.main1
            if [ "$(live)" = "$LIVE0" ]; then echo "ok   the live anchor titer is unchanged"; else echo "FAIL the live anchor titer changed"; fi; }
trap cleanup EXIT
trap 'exit 1' INT TERM
wait_for() { n=0; while [ $n -lt $2 ]; do eval "$1" && return 0; sleep 0.1; n=$((n + 1)); done; return 1; }
cleanup 2>/dev/null
ifconfig pair0 create && ifconfig pair0 inet 10.99.1.1/24 up && ifconfig pair0 inet6 fd99:1::1/64 &&
ifconfig pair1 create && ifconfig pair1 rdomain 11 && ifconfig pair1 inet 10.99.1.2/24 up &&
ifconfig pair1 inet6 fd99:1::2/64 && ifconfig pair1 patch pair0 || { echo "FAIL network setup"; exit 1; }
sleep 2
cp "$H/opener_cases.py" /tmp/opener_cases.py; chmod 644 /tmp/opener_cases.py
run_as() { u=$1; shift; su -s /bin/sh "$u" -c "python3 /tmp/opener_cases.py $D/sock $*"; }

grep -v '^[[:space:]]*load[[:space:]]' /etc/pf.conf > /tmp/opener-pf.main0
{ cat /tmp/opener-pf.main0; echo "anchor \"$A\""; } > /tmp/opener-pf.main1
out=$($O -u _titer -p 443 2>&1); rc=$?
ck "without anchor \"$A\" in the main ruleset the opener does not start, and names the line ($out)" \
   "$([ $rc != 0 ] && echo "$out" | grep -q "pf.conf needs the line: anchor \"$A\"" && ! test -S $D/sock && echo 1)"
{ cat /tmp/opener-pf.main0; echo "pass in quick proto udp from 192.0.2.99"; echo "anchor \"$A\""; } > /tmp/opener-pf.main2
pfctl -q -f /tmp/opener-pf.main2 || { echo "FAIL the main ruleset with a pass quick before the anchor not loaded"; exit 1; }
out=$($O -u _titer -p 443 2>&1); rc=$?
ck "a pass quick rule before the anchor: the opener does not start ($out)" \
   "$([ $rc != 0 ] && echo "$out" | grep -q "belongs before every pass quick rule" && ! test -S $D/sock && echo 1)"
{ cat /tmp/opener-pf.main0; echo "anchor \"$A\" in"; } > /tmp/opener-pf.main2
pfctl -q -f /tmp/opener-pf.main2 || { echo "FAIL the main ruleset with a filtered anchor line not loaded"; exit 1; }
out=$($O -u _titer -p 443 2>&1); rc=$?
ck "an anchor line with a filter (in): the opener does not start ($out)" \
   "$([ $rc != 0 ] && echo "$out" | grep -q "no on, in, out or family" && ! test -S $D/sock && echo 1)"
rm -f /tmp/opener-pf.main2
route -qT 3 add -inet 203.0.113.251/32 127.0.0.1 2>/dev/null     # a table of rdomain 0 that is no rdomain's own
out=$(route -T 3 exec $O -u _titer -p 443 2>&1); rc=$?
ck "started in a routing table that is no rdomain's own: the opener does not start ($out)" \
   "$([ $rc != 0 ] && echo "$out" | grep -q "no rdomain's own" && echo 1)"
route -qT 3 delete -inet 203.0.113.251/32 2>/dev/null
pfctl -q -f /tmp/opener-pf.main1 || { echo "FAIL the main ruleset with the anchor not loaded"; exit 1; }
$O -u _titer -p 443,8443 -x 198.51.100.0/24 & P1=$!
wait_for "test -S $D/sock" 30 || { echo "FAIL the opener did not start"; exit 1; }
u=$(id -u _titer)
g=$(pfctl -a $A -sr 2>/dev/null)
echo "$g" | sed 's/^/     /'
ck "the guard in the anchor: UDP of uid $u from and to ports 443 and 8443, and UDP to them on this machine's addresses" \
   "$(echo "$g" | grep -q "block return out quick on rdomain 0 proto udp from any port = 443 to any user = $u" && echo "$g" | grep -q "block return out quick on rdomain 0 proto udp from any port = 8443 to any user = $u" && echo "$g" | grep -q "block return in quick on rdomain 0 proto udp from any to any port = 443 user = $u" && echo "$g" | grep -q "block return in quick on rdomain 0 proto udp from any to (self) port = 443" && echo "$g" | grep -q "block return out quick on rdomain 0 proto udp from ! (self) to any !received-on any" && echo 1)"
st=$(stat -f '%Su:%Sg %Lp' $D); ss=$(stat -f '%Su:%Sg %Lp' $D/sock)
ck "the directory root:_titer 750 ($st), the socket 660 of its group ($ss)" \
   "$([ "$st" = "root:_titer 750" ] && [ "$ss" = "root:_titer 660" ] && echo 1)"
run_as _titer user || fail=1
# a socket connected again by its holder: bound to this machine's address, port 443; refused out and in
( for k in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15; do
      route -T11 exec python3 -c 'import socket; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.bind(("10.99.1.2",6001)); s.sendto(b"in",("10.99.1.1",443))' 2>/dev/null
      sleep 0.2; done ) & SENDER=$!
run_as _titer reconnect || fail=1
wait $SENDER
# an address made after the opener's start is covered: (self) follows it
ifconfig pair0 inet 10.99.1.9/32 alias
c0=$(pfctl -a $A -vsr 2>/dev/null | grep -A1 'to (self) port = 443' | sed -n 's/.*Packets: *\([0-9]*\).*/\1/p' | head -1)
route -T11 exec python3 -c 'import socket; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.sendto(b"x",("10.99.1.9",443))'
sleep 0.3
c1=$(pfctl -a $A -vsr 2>/dev/null | grep -A1 'to (self) port = 443' | sed -n 's/.*Packets: *\([0-9]*\).*/\1/p' | head -1)
ifconfig pair0 inet 10.99.1.9 delete
ck "UDP to port 443 of an address made after the opener's start is refused by the guard (packets $c0 -> $c1)" \
   "$([ -n "$c1" ] && [ "${c1:-0}" -gt "${c0:-0}" ] && echo 1)"
run_as _titer idle || fail=1
python3 /tmp/opener_cases.py $D/sock root || fail=1
# another user reaches the socket only when the modes allow it: then getpeereid refuses it
chmod 755 $D; chmod 666 $D/sock
run_as nobody other || fail=1
chmod 750 $D; chmod 660 $D/sock
out=$($O -u _titer 2>&1); rc=$?
ck "a second opener is refused by the lock ($out)" "$([ $rc != 0 ] && echo "$out" | grep -q 'another titer-opener runs' && echo 1)"
ck "the first opener is still running" "$(kill -0 $P1 2>/dev/null && echo 1)"
ck "its socket is still there" "$(test -S $D/sock && echo 1)"
kill $P1; wait $P1 2>/dev/null; P1=
$O -u _titer -p 443 -n 2 & P1=$!
wait_for "test -S $D/sock && fstat -p $P1 | grep -q sock" 30
ck "a new opener replaces the stale socket of the one before" "$(kill -0 $P1 2>/dev/null && echo 1)"
run_as _titer slots || fail=1
kill $P1; wait $P1 2>/dev/null; P1=
# a planted link in place of the socket is not removed
ln -sf /etc/passwd $D/sock 2>/dev/null; rm -f $D/sock; ln -s /etc/passwd $D/sock
out=$($O -u _titer 2>&1); rc=$?
ck "a link in place of the socket: the opener refuses to start and leaves it ($out)" \
   "$([ $rc != 0 ] && [ -L $D/sock ] && [ -s /etc/passwd ] && echo 1)"
rm -f $D/sock
out=$($O -u root 2>&1); rc=$?
ck "-u root refused" "$([ $rc != 0 ] && echo 1)"
out=$($O -p 443,all 2>&1); rc=$?
ck "-p all refused (an explicit list only)" "$([ $rc != 0 ] && echo 1)"
out=$($O -p 443 -p 8443 2>&1); rc=$?
ck "a second -p refused" "$([ $rc = 2 ] && echo 1)"
out=$($O -x 10.0.0.0/ 2>&1); rc=$?
ck "-x with an empty length refused" "$([ $rc = 2 ] && echo 1)"
# each -x adds its prefixes: a source in the first of two -x is refused
$O -u _titer -p 443 -x 10.0.0.0/8 -x 192.0.2.0/24 & P1=$!
wait_for "test -S $D/sock && fstat -p $P1 | grep -q sock" 30
run_as _titer xtwice || fail=1
kill $P1; wait $P1 2>/dev/null; P1=
[ $fail = 0 ] && echo "all checks passed"
exit $fail
