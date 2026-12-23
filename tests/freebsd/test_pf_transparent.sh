#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
# FreeBSD, as root: a transparent listener behind pf rdr-to (src/pfnat.c). tests/freebsd/test_pf_transparent.sh [TITER]
# vnet jails c (client, 10.99.1.2) and s (server, 10.99.2.2:80); pf rdr-to on the client's link to titer on 127.0.0.1:18080
set -u
T=${1:-./titer}; case $T in /*) ;; *) T=$PWD/$T;; esac; D=/tmp/pfnat; rm -rf $D; mkdir -p $D/www; chmod 755 $D; echo hello-from-s > $D/www/index.html
cleanup() { [ -f $D/nc.pid ] && kill $(cat $D/nc.pid) 2>/dev/null; [ -f $D/titer.pid ] && kill $(cat $D/titer.pid) 2>/dev/null; jail -r c s 2>/dev/null; ifconfig epair0a destroy 2>/dev/null; ifconfig epair1a destroy 2>/dev/null; pfctl -q -F all 2>/dev/null; pfctl -q -d 2>/dev/null; }
trap cleanup EXIT
kldload -n pf if_epair
a=$(ifconfig epair create); b=$(ifconfig epair create)   # epair0a/b, epair1a/b
ifconfig epair0a inet 10.99.1.1/24 up; ifconfig epair1a inet 10.99.2.1/24 up
jail -c name=c persist vnet vnet.interface=epair0b path=/ host.hostname=c
jail -c name=s persist vnet vnet.interface=epair1b path=/ host.hostname=s
jexec c ifconfig epair0b inet 10.99.1.2/24 up; jexec c route -q add default 10.99.1.1
jexec s ifconfig epair1b inet 10.99.2.2/24 up; jexec s route -q add default 10.99.2.1
jexec s sh -c 'while :; do printf "HTTP/1.0 200 OK\r\nContent-Length: 13\r\n\r\nhello-from-s\n" | nc -N -l 10.99.2.2 80 >/dev/null; done' >/dev/null 2>&1 & echo $! > $D/nc.pid
printf 'rdr pass on epair0a inet proto tcp to port 80 -> 127.0.0.1 port 18080\npass all\n' > $D/pf.conf
i=0; until nc -z -w 1 10.99.2.2 80 2>/dev/null || [ $i -ge 20 ]; do i=$((i+1)); sleep 1; done; echo "server up after ${i}s"
pfctl -q -f $D/pf.conf && pfctl -q -e
cat > $D/titer.conf <<C
listen 127.0.0.1:18080 transparent name=lan
default allow
user titer
pid_file $D/titer.pid
access_log $D/access.log
error_log stderr
C
$T -t -c $D/titer.conf || exit 1
$T -c $D/titer.conf 2>$D/error.log & sleep 2
got=$(jexec c fetch -q -T 5 -o - http://10.99.2.2/index.html)
sleep 1
fail=0
ck() { if [ "$2" = 1 ]; then echo "ok   $1"; else echo "FAIL $1"; fail=1; fi; }
ck "the client's request reaches the server through titer" "$([ "$got" = hello-from-s ] && echo 1)"
ck "the access log names the destination the client asked for (10.99.2.2:80)" "$(grep -q ' 10.99.1.2:[0-9]* 10.99.2.2:80 .* ok ' $D/access.log && echo 1)"
ck "titer runs as user titer, /dev/pf opened before the switch" "$([ "$(ps -o user= -p $(cat $D/titer.pid))" = titer ] && echo 1)"
[ $fail = 0 ] || { cat $D/access.log $D/error.log; exit 1; }
