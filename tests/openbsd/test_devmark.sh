#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
# OpenBSD, as root: `dev IFNAME` and `mark N` of a rule choose the routing table of the upstream connection
# (SO_RTABLE, rdomain(4)). The server's network, IPv4 and IPv6, is behind pair40 in rdomain 13, so that only
# routing table 13 has a route to it: titer (rdomain 0) reaches it from a listener whose rule gives `dev pair40`
# (the table of pair40's rdomain; the route of that table checked to leave through pair40) or `mark 13`, and the
# server sees pair40's address; a listener without them does not reach it. A missing interface, one that is down, one
# without an address of the family and one the route does not leave through fail the connection (connect-failed).
# `titer -t` accepts dev and mark, refuses a bad name, dev with mark and the mark of a table that does not exist.
# titer starts as root and switches to _titer (pledge keeps "wroute" and "route" for the rules' dev and mark).
# Interfaces pair40..pair45 (and the loopbacks lo13 to lo15 of their rdomains) are made and destroyed by the test; pf is not touched.
# tests/openbsd/test_devmark.sh [TITER]
set -u
T=${1:-./titer}; case $T in /*) ;; *) T=$PWD/$T;; esac
D=/var/run/titer-test-devmark; rm -rf $D; mkdir -p $D; chmod 755 $D
cleanup() { [ -f $D/titer.pid ] && kill $(cat $D/titer.pid) 2>/dev/null
            pkill -f "$D/srv.py" 2>/dev/null
            for i in pair41 pair40 pair42 pair43 pair44 pair45 lo13 lo14 lo15; do ifconfig $i destroy 2>/dev/null; done; }
trap cleanup EXIT
# a condition, tried every 0.1 s for at most $2 tenths of a second
wait_for() { n=0; while [ $n -lt $2 ]; do eval "$1" && return 0; sleep 0.1; n=$((n + 1)); done; return 1; }
cleanup 2>/dev/null
pif() {   # pif IF RDOMAIN IPV4/LEN [up|down]
    ifconfig $1 create && ifconfig $1 rdomain $2 && ifconfig $1 inet $3 && ifconfig $1 ${4:-up}
}
pif pair40 13 10.99.7.1/24 && ifconfig pair40 inet6 fd99:7::1/64 &&
pif pair41 14 10.99.7.2/24 && ifconfig pair41 inet6 fd99:7::2/64 && ifconfig pair41 patch pair40 &&
ifconfig lo14 inet 127.0.0.1/8 up &&
pif pair42 13 10.99.8.1/24 down &&                                    # an interface that is down
pif pair44 13 10.99.9.1/24 &&                                         # IPv4 only
pif pair45 15 10.99.9.2/24 && ifconfig pair45 patch pair44 ||
    { echo "FAIL network setup"; exit 1; }
sleep 2   # IPv6 duplicate address detection
cat > $D/srv.py <<'P'
import socket, threading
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
route -T14 exec python3 $D/srv.py >/dev/null 2>&1 &
printf 'listener pd -> dev pair40\nlistener p0 -> allow\nlistener pm -> dev pairnone9\nlistener pl -> dev lo0\n%s\n%s\n%s\n' \
       'listener pn -> dev pair42' 'listener p4 -> dev pair44' 'listener pk -> mark 13' > $D/r.rules
cat > $D/titer.conf <<C
listen 127.0.0.1:18091 proxy name=pd
listen 127.0.0.1:18092 proxy name=p0
listen 127.0.0.1:18093 proxy name=pm
listen 127.0.0.1:18094 proxy name=pl
listen 127.0.0.1:18095 proxy name=pn
listen 127.0.0.1:18096 proxy name=p4
listen 127.0.0.1:18097 proxy name=pk
rules $D/r.rules
default deny
user _titer
pid_file $D/titer.pid
access_log $D/access.log
C
printf 'host x.test -> dev bad/name\n' > $D/bad.rules
printf 'host x.test -> dev pair40 mark 13\n' > $D/both.rules
printf 'host x.test -> mark 250\n' > $D/notab.rules
for b in bad both notab; do printf 'listen 127.0.0.1:18090 proxy\nrules %s/%s.rules\n' $D $b > $D/$b.conf; done
chmod 644 $D/*.rules $D/*.conf $D/srv.py
chown _titer $D
fail=0
ck() { if [ "$2" = 1 ]; then echo "ok   $1"; else echo "FAIL $1"; fail=1; fi; }
okt=$($T -t -c $D/titer.conf 2>&1); okrc=$?
ck "titer -t accepts dev and mark on OpenBSD ($okt)" "$([ $okrc = 0 ] && echo 1)"
bad=$($T -t -c $D/bad.conf 2>&1)
ck "titer -t refuses a bad interface name" "$(echo "$bad" | grep -q "dev 'bad/name' is not a valid interface name" && echo 1)"
both=$($T -t -c $D/both.conf 2>&1)
ck "titer -t refuses dev with mark (both are the routing table)" "$(echo "$both" | grep -q 'dev and mark: on OpenBSD both choose' && echo 1)"
notab=$($T -t -c $D/notab.conf 2>&1)
ck "titer -t refuses the mark of a routing table that does not exist" "$(echo "$notab" | grep -q 'has no table 250' && echo 1)"
[ $okrc = 0 ] || exit 1
wait_for "fstat -u root 2>/dev/null | grep -q '10.99.7.2:80'" 50 || { echo "FAIL the server did not start"; exit 1; }
$T -c $D/titer.conf 2>>$D/error.log &
wait_for "test -s $D/titer.pid && fstat -u _titer | grep -q '127.0.0.1:18097'" 50 || { echo "FAIL titer did not start"; cat $D/error.log; exit 1; }
pl=$(grep -o 'pledge("[^"]*")' $D/error.log | head -1)
ck "the pledge keeps wroute and route for the rules' dev ($pl)" "$(echo "$pl" | grep -q 'wroute route' && echo 1)"
get() { curl -s -m 3 -x http://127.0.0.1:$1 "$2" 2>&1; }
code() { curl -s -m 3 -o /dev/null -w '%{http_code}' -x http://127.0.0.1:$1 "$2" 2>&1; }
got4=$(get 18091 http://10.99.7.2/)
ck "dev pair40: the server routed in table 13 only is reached over IPv4 and sees pair40's address ($got4)" \
   "$([ "$got4" = peer=10.99.7.1 ] && echo 1)"
got6=$(get 18091 'http://[fd99:7::2]/')
ck "dev pair40: the same over IPv6, the server sees pair40's IPv6 address ($got6)" \
   "$([ "$got6" = peer=fd99:7::1 ] && echo 1)"
# the RTM_GET answers of other processes reach titer's routing socket too: 60 of them queued before a dev
# connection must not crowd out its own answer
for i in $(jot 60); do route -n get 10.99.7.2 >/dev/null 2>&1; done
gotq=$(get 18091 http://10.99.7.2/)
ck "dev after 60 route lookups of another process: still reached ($gotq)" "$([ "$gotq" = peer=10.99.7.1 ] && echo 1)"
gotk=$(get 18097 http://10.99.7.2/)
ck "mark 13: the connection in routing table 13 reaches the server ($gotk)" "$([ "$gotk" = peer=10.99.7.1 ] && echo 1)"
got0=$(code 18092 http://10.99.7.2/)
ck "no dev, no mark (table 0): the same server is not reached ($got0)" "$([ "$got0" != 200 ] && echo 1)"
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
ck "dev pair44 (table 13) to the server, which table 13 routes through pair40: fails ('leaves through another interface')" \
   "$(fails 18096 p4 http://10.99.7.2/ 'dev: the route to the destination leaves through another interface' && echo 1)"
ck "dev lo0, whose table 0 does not route the server through lo0: fails ('another interface' or 'no route')" \
   "$(fails 18094 pl http://10.99.7.2/ 'dev: (the route to the destination leaves through another interface|no route to the destination)' && echo 1)"
kill -0 $(cat $D/titer.pid) 2>/dev/null
ck "titer is still running (no pledge violation)" "$([ $? = 0 ] && echo 1)"
[ $fail = 0 ] || { cat $D/access.log $D/error.log; exit 1; }
echo "all checks passed"
