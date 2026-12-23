#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
# FreeBSD, as root: `dev IFNAME` of a rule makes the upstream connection leave through the named interface (the
# interface's routing table (FIB) with SO_SETFIB, the route of that table to the destination checked to leave
# through the interface). The server's network, IPv4 and IPv6, is behind the epair tdev0a, whose routes are in FIB 1
# only: titer reaches it from a listener whose rule gives `dev tdev0a` (the server sees tdev0a's address) and not
# from one without; a missing interface, one that is down, one without an address of the family and one the route
# does not leave through fail the connection (connect-failed); `titer -t` accepts dev, refuses a bad name and dev
# with mark. titer runs as the user titer in capability mode (the route is read by the sandbox helper). net.fibs is
# raised to 2 when lower (FreeBSD lowers it only at the next boot; an empty FIB 1 changes nothing).
# tests/freebsd/test_dev.sh [TITER]
set -u
T=${1:-./titer}; case $T in /*) ;; *) T=$PWD/$T;; esac
D=/var/run/titer-test-dev; rm -rf $D; mkdir -p $D; chmod 755 $D
J=devj
cleanup() { [ -f $D/titer.pid ] && kill $(cat $D/titer.pid) 2>/dev/null
            jail -r $J 2>/dev/null; for i in tdev0a tdev1a tdev2a; do ifconfig $i destroy 2>/dev/null; done; }
trap cleanup EXIT
# a condition, tried every 0.1 s for at most $2 tenths of a second
wait_for() { n=0; while [ $n -lt $2 ]; do eval "$1" && return 0; sleep 0.1; n=$((n + 1)); done; return 1; }
pair() {   # pair NAME: an epair NAMEa/NAMEb
    p=$(ifconfig epair create) || exit 1
    ifconfig $p name ${1}a >/dev/null; ifconfig ${p%a}b name ${1}b >/dev/null
}
kldload -n if_epair
[ "$(sysctl -n net.fibs)" -ge 2 ] || sysctl -q net.fibs=2 >/dev/null
cleanup 2>/dev/null
pair tdev0; pair tdev1; pair tdev2
ifconfig tdev0a fib 1
ifconfig tdev0a inet6 -ifdisabled no_dad
ifconfig tdev0a inet 10.99.7.1/24 up                     # the connected routes in FIB 1 only
ifconfig tdev0a inet6 fd99:7::1/64
ifconfig tdev1a fib 1; ifconfig tdev1a inet 10.99.8.1/24; ifconfig tdev1a down   # an interface that is down
ifconfig tdev2a fib 1; ifconfig tdev2a inet 10.99.9.1/24 up         # IPv4 only
jail -c name=$J persist vnet vnet.interface=tdev0b path=/ host.hostname=$J
jexec $J ifconfig tdev0b inet6 -ifdisabled no_dad
jexec $J ifconfig tdev0b inet 10.99.7.2/24 up
jexec $J ifconfig tdev0b inet6 fd99:7::2/64
cat > $D/srv.py <<'P'
import socket, sys, threading
def serve(fam, addr):
    s = socket.socket(fam, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((addr, 80)); s.listen(16)
    while True:
        c, peer = s.accept()
        c.recv(4096)
        b = ("peer=%s\n" % peer[0]).encode()
        c.sendall(b"HTTP/1.0 200 OK\r\nContent-Length: %d\r\n\r\n" % len(b) + b); c.close()
threading.Thread(target=serve, args=(socket.AF_INET6, "fd99:7::2"), daemon=True).start()
serve(socket.AF_INET, "10.99.7.2")
P
jexec $J /usr/local/bin/python3 $D/srv.py >/dev/null 2>&1 &
printf 'listener pd -> dev tdev0a\nlistener p0 -> allow\nlistener pm -> dev tdevnone9\nlistener pl -> dev lo0\n%s\n%s\n' \
       'listener pn -> dev tdev1a' 'listener p4 -> dev tdev2a' > $D/r.rules
cat > $D/titer.conf <<C
listen 127.0.0.1:18091 proxy name=pd
listen 127.0.0.1:18092 proxy name=p0
listen 127.0.0.1:18093 proxy name=pm
listen 127.0.0.1:18094 proxy name=pl
listen 127.0.0.1:18095 proxy name=pn
listen 127.0.0.1:18096 proxy name=p4
rules $D/r.rules
default deny
user titer
pid_file $D/titer.pid
access_log $D/access.log
C
printf 'host x.test -> dev bad/name\n' > $D/bad.rules
printf 'host x.test -> dev tdev0a mark 1\n' > $D/both.rules
for b in bad both; do printf 'listen 127.0.0.1:18090 proxy\nrules %s/%s.rules\n' $D $b > $D/$b.conf; done
chmod 644 $D/*.rules $D/*.conf $D/srv.py
fail=0
ck() { if [ "$2" = 1 ]; then echo "ok   $1"; else echo "FAIL $1"; fail=1; fi; }
okt=$($T -t -c $D/titer.conf 2>&1); okrc=$?
ck "titer -t accepts dev on FreeBSD ($okt)" "$([ $okrc = 0 ] && echo 1)"
bad=$($T -t -c $D/bad.conf 2>&1)
ck "titer -t refuses a bad interface name" "$(echo "$bad" | grep -q "dev 'bad/name' is not a valid interface name" && echo 1)"
both=$($T -t -c $D/both.conf 2>&1)
ck "titer -t refuses dev with mark (both are the FIB)" "$(echo "$both" | grep -q 'dev and mark: on FreeBSD both choose' && echo 1)"
[ $okrc = 0 ] || exit 1
wait_for "jexec $J sockstat -l -4 -p 80 | grep -q 10.99.7.2" 50 || { echo "FAIL the server did not start"; exit 1; }
$T -c $D/titer.conf 2>>$D/error.log &
wait_for "sockstat -l -4 -p 18096 | grep -q titer" 50 || { echo "FAIL titer did not start"; cat $D/error.log; exit 1; }
get() { curl -s -m 3 -x http://127.0.0.1:$1 "$2" 2>&1; }
code() { curl -s -m 3 -o /dev/null -w '%{http_code}' -x http://127.0.0.1:$1 "$2" 2>&1; }
got4=$(get 18091 http://10.99.7.2/)
ck "dev tdev0a: the server routed in FIB 1 only is reached over IPv4 and sees tdev0a's address ($got4)" \
   "$([ "$got4" = peer=10.99.7.1 ] && echo 1)"
got6=$(get 18091 'http://[fd99:7::2]/')
ck "dev tdev0a: the same over IPv6, the server sees tdev0a's IPv6 address ($got6)" \
   "$([ "$got6" = peer=fd99:7::1 ] && echo 1)"
got0=$(code 18092 http://10.99.7.2/)
ck "no dev (FIB 0): the same server is not reached ($got0)" "$([ "$got0" != 200 ] && echo 1)"
# a request through listener L (port P) to URL fails: 502, its access-log line ends with connect-failed and the
# error-log lines it adds give REASON (an extended regular expression)
fails() {   # fails P L URL REASON
    a0=$(wc -l < $D/access.log 2>/dev/null || echo 0); e0=$(wc -l < $D/error.log)
    c=$(code $1 "$3")
    [ "$c" = 502 ] &&
    wait_for "tail -n +$((a0 + 1)) $D/access.log | grep -q 'Z $2 .* connect-failed '" 30 &&
    wait_for "tail -n +$((e0 + 1)) $D/error.log | grep -Eq \"$4\"" 30
}
ck "dev of a missing interface: the connection fails (502, connect-failed, 'no such interface')" \
   "$(fails 18093 pm http://10.99.7.2/ 'dev: no such interface' && echo 1)"
ck "dev of an interface that is down: the connection fails ('the interface is down')" \
   "$(fails 18095 pn http://10.99.8.2/ 'dev: the interface is down' && echo 1)"
ck "dev of an interface without an IPv6 address, IPv6 destination: fails ('no IPv6 address')" \
   "$(fails 18096 p4 'http://[fd99:7::2]/' 'dev: the interface has no IPv6 address' && echo 1)"
ck "dev tdev2a (FIB 1) to the server, which FIB 1 routes through tdev0a: fails ('leaves through another interface')" \
   "$(fails 18096 p4 http://10.99.7.2/ 'dev: the route to the destination leaves through another interface' && echo 1)"
ck "dev lo0, whose FIB 0 does not route the server through lo0: fails ('another interface' or 'no route')" \
   "$(fails 18094 pl http://10.99.7.2/ 'dev: (the route to the destination leaves through another interface|no route to the destination)' && echo 1)"
[ $fail = 0 ] || { cat $D/access.log $D/error.log; exit 1; }
echo "all checks passed"
