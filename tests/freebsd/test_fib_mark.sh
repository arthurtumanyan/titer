#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
# FreeBSD, as root: `mark N` of a rule is the routing table (FIB) of the connection to the destination (SO_SETFIB).
# The server's network is routed in FIB 1 only: titer reaches it from a listener whose rule gives mark 1 and not from one without; a mark past net.fibs is
# refused when the rules are read. net.fibs is raised to 2 when lower; FreeBSD lowers it only at the next boot (an empty
# FIB 1 changes nothing). tests/freebsd/test_fib_mark.sh [TITER]
set -u
T=${1:-./titer}; case $T in /*) ;; *) T=$PWD/$T;; esac
D=/tmp/fibmark; rm -rf $D; mkdir -p $D; chmod 755 $D
fibs0=$(sysctl -n net.fibs)
cleanup() { [ -f $D/nc.pid ] && kill $(cat $D/nc.pid) 2>/dev/null; [ -f $D/titer.pid ] && kill $(cat $D/titer.pid) 2>/dev/null
            jail -r s 2>/dev/null; ifconfig epair5a destroy 2>/dev/null; }
trap cleanup EXIT
kldload -n if_epair
[ "$fibs0" -ge 2 ] || sysctl -q net.fibs=2 >/dev/null
ifconfig epair5 create >/dev/null
ifconfig epair5a fib 1; ifconfig epair5a inet 10.99.5.1/24 up       # the connected route in FIB 1 only
jail -c name=s persist vnet vnet.interface=epair5b path=/ host.hostname=s
jexec s ifconfig epair5b inet 10.99.5.2/24 up
jexec s sh -c 'while :; do printf "HTTP/1.0 200 OK\r\nContent-Length: 13\r\n\r\nhello-from-s\n" | nc -N -l 10.99.5.2 80 >/dev/null; done' >/dev/null 2>&1 & echo $! > $D/nc.pid
printf 'listener p1 -> mark 1\nlistener p0 -> allow\n' > $D/r.rules
printf 'host x.test -> mark %s\n' $(( $(sysctl -n net.fibs) )) > $D/bad.rules
cat > $D/titer.conf <<C
listen 127.0.0.1:18081 proxy name=p1
listen 127.0.0.1:18083 proxy name=p0
rules $D/r.rules
default deny
user titer
pid_file $D/titer.pid
access_log $D/access.log
C
printf 'listen 127.0.0.1:18082 proxy\nrules %s/bad.rules\n' $D > $D/bad.conf
chmod 644 $D/*.rules $D/*.conf
fail=0
ck() { if [ "$2" = 1 ]; then echo "ok   $1"; else echo "FAIL $1"; fail=1; fi; }
bad=$($T -t -c $D/bad.conf 2>&1)
ck "a mark past net.fibs refused when the rules are read" "$(echo "$bad" | grep -q 'routing table (FIB)' && echo 1)"
$T -c $D/titer.conf 2>$D/error.log & sleep 2
got1=$(curl -s -m 5 -x http://127.0.0.1:18081 http://10.99.5.2:80/ 2>&1)
got0=$(curl -s -m 5 -o /dev/null -w '%{http_code}' -x http://127.0.0.1:18083 http://10.99.5.2:80/ 2>&1)
ck "mark 1: the server routed in FIB 1 only is reached" "$([ "$got1" = hello-from-s ] && echo 1)"
ck "no mark (FIB 0): the same server is not reached ($got0)" "$([ "$got0" != 200 ] && echo 1)"
[ $fail = 0 ] || { echo "got1=$got1"; cat $D/access.log $D/error.log; exit 1; }
