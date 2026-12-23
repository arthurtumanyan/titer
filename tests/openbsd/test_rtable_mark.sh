#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
# OpenBSD, as root: `mark N` of a rule is the routing table of the connection to the destination (SO_RTABLE, rdomain(4)).
# The server's network is routed in table 7 only (pair70 in rdomain 7, its peer pair71 and the server in rdomain 8):
# titer, in rdomain 0, reaches it from a listener whose rule gives mark 7 and not from one without. A mark past 255
# and a table that does not exist are refused when the rules are read; the pledge keeps "wroute" only when the rules
# titer starts with use a mark, and a reload that brings one to a titer without it is refused, titer still running.
# The pair interfaces, lo7, lo8 and the server are removed at the end; the routing tables 7 and 8 stay, empty, in
# rdomain 0 until the next boot (a routing table cannot be deleted), and a later run uses them again.
# tests/openbsd/test_rtable_mark.sh [TITER]
set -u
T=${1:-./titer}; case $T in /*) ;; *) T=$PWD/$T;; esac
D=/tmp/rtmark; rm -rf $D; mkdir -p $D; chmod 755 $D
U=_titer; id $U >/dev/null 2>&1 || U=nobody
# tables 7 and 8 unused (none, or empty ones of an earlier run: no route, no interface, no process), 9 absent
for t in 7 8; do
  if [ -n "$(route -T $t -n show 2>/dev/null | grep -E '^[0-9a-f]')" ] || ifconfig lo$t >/dev/null 2>&1 ||
     [ -n "$(ps -axo rtable= | awk -v t=$t '$1 == t')" ]; then
    echo "SKIP: routing table $t is in use; the test needs 7 and 8 unused"; exit 77
  fi
done
if route -T 9 -n show >/dev/null 2>&1; then echo "SKIP: routing table 9 exists; the test needs it absent"; exit 77; fi
cleanup() {
  pkill -T 8 2>/dev/null                        # the server: the only processes of table 8 (checked above)
  for p in $D/titer.pid $D/titer2.pid; do [ -f $p ] && kill $(cat $p) 2>/dev/null; done
  sleep 1
  ifconfig pair70 destroy 2>/dev/null; ifconfig pair71 destroy 2>/dev/null
  ifconfig lo7 destroy 2>/dev/null; ifconfig lo8 destroy 2>/dev/null
  rm -rf $D
}
trap cleanup EXIT
ifconfig pair70 create; ifconfig pair70 rdomain 7; ifconfig pair70 inet 10.99.7.1/24 up
ifconfig pair71 create; ifconfig pair71 rdomain 8; ifconfig pair71 inet 10.99.7.2/24 up
ifconfig pair70 patch pair71
route -T 8 exec sh -c 'while :; do printf "HTTP/1.0 200 OK\r\nContent-Length: 13\r\n\r\nhello-from-s\n" | nc -N -l 10.99.7.2 80 >/dev/null; done' >/dev/null 2>&1 &
printf 'listener p7 -> mark 7\nlistener p0 -> allow\n' > $D/r.rules
printf 'host x.test -> mark 256\n' > $D/range.rules
printf 'host x.test -> mark 9\n' > $D/none.rules
printf 'listener q -> allow\n' > $D/q.rules
cat > $D/titer.conf <<C
listen 127.0.0.1:18081 proxy name=p7
listen 127.0.0.1:18083 proxy name=p0
rules $D/r.rules
default deny
user $U
pid_file $D/titer.pid
access_log $D/access.log
C
cat > $D/titer2.conf <<C
listen 127.0.0.1:18085 proxy name=q
rules $D/q.rules
default deny
user $U
pid_file $D/titer2.pid
C
printf 'listen 127.0.0.1:18082 proxy\nrules %s/range.rules\n' $D > $D/range.conf
printf 'listen 127.0.0.1:18082 proxy\nrules %s/none.rules\n' $D > $D/none.conf
chmod 644 $D/*.rules $D/*.conf
fail=0
ck() { if [ "$2" = 1 ]; then echo "ok   $1"; else echo "FAIL $1"; fail=1; fi; }
out=$($T -t -c $D/range.conf 2>&1)
ck "a mark past 255 refused when the rules are read" "$(echo "$out" | grep -q 'routing table of the connection, 0 to 255' && echo 1)"
out=$($T -t -c $D/none.conf 2>&1)
ck "a mark naming a table that does not exist refused when the rules are read" "$(echo "$out" | grep -q 'has no table 9' && echo 1)"
echo "$out" | grep -q 'has no table 9' || echo "  titer -t: $out"
$T -c $D/titer.conf 2>$D/error.log & sleep 2
ck "the rules start with a mark: the pledge keeps wroute" "$(grep -q 'pledge(".* wroute' $D/error.log && echo 1)"
got7=$(curl -s -m 5 -x http://127.0.0.1:18081 http://10.99.7.2:80/ 2>&1)
got0=$(curl -s -m 5 -o /dev/null -w '%{http_code}' -x http://127.0.0.1:18083 http://10.99.7.2:80/ 2>&1)
ck "mark 7: the server routed in table 7 only is reached" "$([ "$got7" = hello-from-s ] && echo 1)"
ck "no mark (table 0): the same server is not reached ($got0)" "$([ "$got0" != 200 ] && echo 1)"
$T -c $D/titer2.conf 2>$D/error2.log & sleep 2
ck "rules without a mark: the pledge has no wroute" "$(grep 'pledge(' $D/error2.log | grep -vq wroute && echo 1)"
printf 'listener q -> mark 7\n' > $D/q.rules
kill -HUP $(cat $D/titer2.pid); sleep 2
ck "a reload that brings a mark without wroute: refused with the reason, titer still running" \
   "$(grep -q 'needs the pledge promise "wroute"' $D/error2.log && kill -0 $(cat $D/titer2.pid) 2>/dev/null && echo 1)"
r=$(curl -s -m 12 -o /dev/null -w '%{http_code}' -x http://127.0.0.1:18085 http://10.99.7.2:80/ 2>&1)
ck "the rules before the reload still serve ($r)" "$([ "$r" != 000 ] && echo 1)"
[ $fail = 0 ] || { echo "got7=$got7"; cat $D/access.log $D/error.log $D/error2.log 2>&1 | grep -v 'open-file limit'; exit 1; }
