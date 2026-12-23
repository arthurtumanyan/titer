#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
# FreeBSD, as root: keep_client_ip is accepted for titer as root (tproxy and quic listeners) and refused together with
# user (IP_BINDANY is root's); titer system show prints titer's ipfw rules for it. The mechanism is checked too: in
# vnet jails c (client 10.99.1.2), r (the router, forwarding, pf enabled with pass all) and s (server 10.99.2.2:80),
# a socket of r bound to the client's address with IP_BINDANY never completes its connection to s with pf alone (no
# divert-reply: the server's answer is forwarded to the client), and completes once titer's ipfw rules are loaded;
# the client's own forwarded connections stay as they were.
#   tests/freebsd/test_keepip.sh [TITER]
# proves: F-PROXY-KEEPCLIENT
set -u
T=${1:-./titer}; case $T in /*) ;; *) T=$PWD/$T;; esac
[ "$(id -u)" = 0 ] || { echo "test_keepip.sh: needs root"; exit 77; }
D=/var/run/titer-keepip; rm -rf $D; mkdir -p $D; chmod 755 $D
E0= E1=
kldstat -q -m ipfw && IPFW=kept || IPFW=loaded     # the test unloads only what it loaded
cleanup() {
    for f in nc.pid own.pid; do [ -s $D/$f ] && kill $(cat $D/$f) 2>/dev/null; done
    for i in $E0 $E1; do jexec r ifconfig $i destroy 2>/dev/null || ifconfig $i destroy 2>/dev/null; done
    jail -r c r s 2>/dev/null
    [ $IPFW = loaded ] && kldunload ipfw 2>/dev/null
    rm -rf $D
}
trap cleanup EXIT
fail=0
ck() { if [ "$2" = 1 ]; then echo "ok   $1"; else echo "FAIL $1"; fail=1; fi; }
conf() {    # NAME LISTEN [USER]: a titer.conf
    { echo "listen $2"; [ -n "${3:-}" ] && echo "user $3"; echo "pid_file $D/$1.pid"; echo "error_log stderr"; } > $D/$1.conf
}
why="user titer: keep_client_ip binds to the client's address (IP_BINDANY), which only root may do here"
conf tp '127.0.0.1:18081 tproxy keep_client_ip'
out=$($T -t -c $D/tp.conf 2>&1); rc=$?
ck "titer -t accepts tproxy keep_client_ip as root ($rc)" "$([ $rc = 0 ] && echo 1)"
conf tpu '127.0.0.1:18081 tproxy keep_client_ip' titer
out=$($T -t -c $D/tpu.conf 2>&1); rc=$?
ck "titer -t refuses tproxy keep_client_ip with user, with the reason ($rc)" "$([ $rc != 0 ] && printf '%s' "$out" | grep -q "$why" && echo 1)"
conf q '127.0.0.1:18443 quic keep_client_ip'
out=$($T -t -c $D/q.conf 2>&1); rc=$?
ck "titer -t accepts quic keep_client_ip as root ($rc)" "$([ $rc = 0 ] && echo 1)"
out=$(timeout 10 $T -c $D/tpu.conf 2>&1); rc=$?
ck "the start refuses it with user and ends ($rc)" "$([ $rc != 0 ] && [ $rc != 124 ] && printf '%s' "$out" | grep -q "$why" && echo 1)"
printf 'listen 0.0.0.0:18081 tproxy keep_client_ip\nlisten [::]:18081 tproxy keep_client_ip\nlisten 0.0.0.0:18443 quic keep_client_ip\nfirewall yes\nfirewall_interfaces lo0\n' > $D/fw.conf
out=$($T system show -c $D/fw.conf 2>&1)
rules=$(printf '%s\n' "$out" | sed -n "/^ipfw -q \/dev\/stdin <<'EOF'$/,/^EOF$/p" | sed '1d;$d')
ck "titer system show prints titer's ipfw rules: TCP of both families, UDP of IPv4 (the quic listener), no UDP of IPv6" \
    "$(printf '%s\n' "$rules" | grep -q '^add 53 set 30 skipto 58 tcp from not me to any ip4 ' && printf '%s\n' "$rules" | grep -q '^add 54 set 30 skipto 59 tcp from not me6 to any ip6 ' && printf '%s\n' "$rules" | grep -q '^add 55 set 30 skipto 58 udp from not me to any ip4 ' && ! printf '%s\n' "$rules" | grep -q '^add 56 ' && echo 1)"

# the reason: the answers to a socket bound with IP_BINDANY to the client's address are not delivered to it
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
printf 'pass all\n' | jexec r pfctl -q -f - 2>/dev/null; jexec r pfctl -q -e 2>/dev/null
jexec s /usr/local/bin/python3 -m http.server -b 10.99.2.2 80 >/dev/null 2>&1 & echo $! > $D/nc.pid     # threaded
cat > $D/bindany.py <<'PY'
import socket, struct, sys
s = socket.socket(); s.settimeout(3)
if sys.argv[1] in ("bindany", "nocookie"):
    s.setsockopt(socket.IPPROTO_IP, 24, 1)   # IP_BINDANY, ip(4)
    if sys.argv[1] == "bindany":             # SO_USER_COOKIE (socket(7)), titer's value: ipfw's sockarg
        s.setsockopt(socket.SOL_SOCKET, 0x1015, struct.pack("I", 0x74697472))
    s.bind(("10.99.1.2", 0))
elif sys.argv[1].startswith("from="):        # the client, from a given source port
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("10.99.1.2", int(sys.argv[1][5:])))
try:
    s.connect(("10.99.2.2", 80)); print("connected", s.getsockname()[1], flush=True)
    if len(sys.argv) > 2:
        __import__("time").sleep(float(sys.argv[2]))         # held open
except OSError as e:
    print("failed:", e)
PY
i=0; until jexec r python3 $D/bindany.py plain | grep -q '^connected'  || [ $i -ge 10 ]; do i=$((i+1)); sleep 0.5; done
ck "the router reaches the server from its own address" "$(jexec r python3 $D/bindany.py plain | grep -q '^connected' && echo 1)"
got=$(jexec r python3 $D/bindany.py bindany)
ck "pf alone: from the client's address (IP_BINDANY) the connection never completes ($got)" "$(printf '%s' "$got" | grep -q '^failed' && echo 1)"
[ $IPFW = loaded ] && { kenv -q net.inet.ip.fw.default_to_accept=1; kldload ipfw; }
printf '%s\n' "$rules" | jexec r ipfw -q /dev/stdin
got=$(jexec r python3 $D/bindany.py bindany)
ck "with titer's ipfw rules the connection from the client's address completes ($got)" "$(printf '%s' "$got" | grep -q '^connected' && echo 1)"
got=$(jexec r python3 $D/bindany.py nocookie)
ck "a socket from the client's address without titer's SO_USER_COOKIE records no state: it never completes ($got)" "$(printf '%s' "$got" | grep -q '^failed' && echo 1)"
# both held open for 3 s: the router's from the client's address and the client's own, forwarded by the router
jexec r python3 $D/bindany.py bindany 3 > $D/r.out & p1=$!
jexec c python3 $D/bindany.py plain 3 > $D/c.out & p2=$!
sleep 1.5
n=$(jexec r ipfw -d list 2>/dev/null | grep -c 'STATE tcp 10.99.1.2 [0-9]* <-> 10.99.2.2 80 :titer$')
wait $p1 $p2
ck "the client's own connection, forwarded by the router, is left as it was ($(cat $D/c.out))" "$(grep -q '^connected' $D/c.out && echo 1)"
ck "one state of titer's rules, the router's connection alone, none of the forwarded one ($n)" "$(grep -q '^connected' $D/r.out && [ "$n" = 1 ] && echo 1)"
# a packet that rides titer's state reaches no other service of the router: the client sends to the server from the
# source port of the router's held connection; the answers go to the loopback port 1023 where nothing listens, never
# to the router's own listener on the packet's port 80
jexec r /usr/local/bin/python3 -m http.server -b 127.0.0.1 80 >/dev/null 2>&1 & echo $! > $D/own.pid
sleep 1
jexec r python3 $D/bindany.py bindany 4 > $D/r.out & p1=$!
sleep 1
x=$(awk '{ print $2 }' $D/r.out)
got=$(jexec c python3 $D/bindany.py from=$x)
wait $p1
ck "a client riding the state (from port ${x:-?}) does not reach the router's listener on 127.0.0.1:80 ($got)" "$([ -n "$x" ] && printf '%s' "$got" | grep -q '^failed' && echo 1)"
kill $(cat $D/own.pid) 2>/dev/null
jexec r ipfw -q delete set 30
[ $fail = 0 ] && echo "test_keepip: all passed"
exit $fail
