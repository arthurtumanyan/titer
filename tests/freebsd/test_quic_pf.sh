#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
# FreeBSD, as root: a quic listener behind pf (firewall yes). titer system apply loads the anchor titer with the UDP
# redirect (rdr-to the quic listener); titer reads each new flow's original destination from pf's state
# (DIOCNATLOOK) and relays it from a socket of the flow's own, connected to the client, whose replies pf gives the
# original destination as their source. tests/freebsd/test_quic_pf.sh [TITER [PORT]]: the listener's port, 299 by
# default (firewall yes refuses a port of 1024 or above); a port below 1024 keeps root's listener socket, and the replies leave through it (IP_SENDSRCADDR)
# vnet jails c (client 10.99.1.2), r (the router: its own pf, forwarding and titer) and s (a UDP echo on
# 10.99.2.2:443, which writes the sender of each datagram); the host's pf, forwarding and journal are never touched.
# The datagrams of the first phases are no QUIC: such a flow is a udp flow of the listener, decided by the rules as a
# QUIC one is; the last phase is HTTP/3 (aioquic) with TITER_AIOQUIC_PYTHON.
set -u
T=${1:-./titer}; case $T in /*) ;; *) T=$PWD/$T;; esac
P=${2:-299}
D=/var/run/titer-quicpf; rm -rf $D; mkdir -p $D; chmod 755 $D
E0= E1=
kldstat -q -m ipfw && IPFW=kept || IPFW=loaded     # the test unloads only what it loaded
cleanup() {
    for f in echo.pid h3.pid run/titer.pid keep.pid; do [ -s $D/$f ] && kill $(cat $D/$f) 2>/dev/null; done
    sleep 1
    # the pairs destroyed inside jail r (one end takes the other along): a jail may stay dying for minutes
    for i in $E0 $E1; do jexec r ifconfig $i destroy 2>/dev/null || ifconfig $i destroy 2>/dev/null; done
    jail -r c r s 2>/dev/null
    [ $IPFW = loaded ] && kldunload ipfw 2>/dev/null
    rm -rf $D
}
trap cleanup EXIT
cat > $D/echo.c <<'C'
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
int main(int argc, char **argv)
{
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in a = { .sin_len = sizeof a, .sin_family = AF_INET, .sin_port = htons(443) };
    inet_pton(AF_INET, argv[1], &a.sin_addr);
    if (bind(s, (struct sockaddr *)&a, sizeof a) != 0)
        return perror("bind"), 1;
    setvbuf(stdout, NULL, _IOLBF, 0);
    for (;;) {
        char b[2048], out[2100];
        struct sockaddr_in p;
        socklen_t pl = sizeof p;
        ssize_t n = recvfrom(s, b, sizeof b - 1, 0, (struct sockaddr *)&p, &pl);
        if (n < 0)
            continue;
        b[n] = '\0';
        printf("%s:%u %s\n", inet_ntoa(p.sin_addr), ntohs(p.sin_port), b);
        int l = snprintf(out, sizeof out, "echo:%s", b);
        sendto(s, out, (size_t)l, 0, (struct sockaddr *)&p, pl);
    }
}
C
cc -o $D/echo $D/echo.c || exit 1
kldload -n pf if_epair
E0=$(ifconfig epair create); E1=$(ifconfig epair create); B0=${E0%a}b; B1=${E1%a}b
jail -c name=r persist vnet vnet.interface=$E0 vnet.interface=$E1 path=/ host.hostname=r
jail -c name=c persist vnet vnet.interface=$B0 path=/ host.hostname=c
jail -c name=s persist vnet vnet.interface=$B1 path=/ host.hostname=s
jexec r ifconfig lo0 inet 127.0.0.1/8 up
jexec r ifconfig $E0 inet 10.99.1.1/24 up; jexec r ifconfig $E1 inet 10.99.2.1/24 up
jexec c ifconfig $B0 inet 10.99.1.2/24 up; jexec c route -q add default 10.99.1.1
jexec s ifconfig $B1 inet 10.99.2.2/24 up; jexec s route -q add default 10.99.2.1
jexec r sysctl -q net.inet.ip.forwarding=1 >/dev/null     # routed before titer: the undo keeps it so
jexec s $D/echo 10.99.2.2 > $D/echo.log 2>&1 & echo $! > $D/echo.pid

cat > $D/titer.conf <<C
listen 0.0.0.0:$P quic name=q
firewall yes
firewall_interfaces $E0
firewall_quic_ports 443
forwarding ipv4
default allow
user titer
pid_file $D/run/titer.pid
access_log $D/run/access.log
error_log stderr
C
mkdir -p $D/run; chown titer $D/run
J="env TITER_JOURNAL=$D/sys/changes.json"
fail=0
ck() { if [ "$2" = 1 ]; then echo "ok   $1"; else echo "FAIL $1"; fail=1; fi; }
rules() { jexec r pfctl -a titer -sr 2>/dev/null; }
# a datagram from the client (from source port $2 when given), and the reply it got within 3 s
ask() { jexec c sh -c "printf '%s' '$1' | nc -u -w 3 ${2:+-p $2} 10.99.2.2 443" 2>/dev/null | head -c 200; }

printf 'anchor "titer"\npass all\n' > $D/pf.conf; jexec r pfctl -q -f $D/pf.conf; jexec r pfctl -q -e 2>/dev/null
out=$(jexec r $J $T system apply -c $D/titer.conf 2>&1); rc=$?
echo "$out" | sed 's/^/     /'
ck "the apply loads the UDP redirect to the quic listener" "$([ $rc = 0 ] && rules | grep -q "pass in quick on $E0 inet proto udp from any to ! <titer_local> port = https .*rdr-to 127.0.0.1 port $P" && echo 1)"

jexec r $J $T -c $D/titer.conf 2>$D/run/error.log & sleep 2
got=$(ask ping1)
ck "the client's datagram is answered from 10.99.2.2:443 (pf's state gives the reply its source)" "$([ "$got" = echo:ping1 ] && echo 1)"
ck "the server got it from the router, not the client: relayed by titer, not forwarded" "$(grep -q '^10.99.2.1:[0-9]* ping1$' $D/echo.log && ! grep -q '^10.99.1.2:' $D/echo.log && echo 1)"
g1=$(ask ping2 40001); g2=$(ask ping3 40002)
ck "two flows of one client (two source ports), each answered" "$([ "$g1" = echo:ping2 ] && [ "$g2" = echo:ping3 ] && echo 1)"
ck "titer runs in capability mode" "$(procstat -s $(cat $D/run/titer.pid) | awk 'NR > 1 { print $10 }' | grep -q C && echo 1)"

# a flow is logged when it ends: titer's stop ends them (the anchor stays: the daemon changes nothing)
p=$(cat $D/run/titer.pid); kill $p; i=0; while kill -0 $p 2>/dev/null && [ $i -lt 20 ]; do i=$((i+1)); sleep 0.5; done
ck "the access log names the destination the client asked for" "$(grep -q ' 10.99.1.2:40001 10.99.2.2:443 .* udp ' $D/run/access.log && echo 1)"
n0=$(wc -l < $D/echo.log)
got=$(ask ping4)
ck "titer stopped: no answer, and nothing reaches the server past titer" "$([ -z "$got" ] && [ "$(wc -l < $D/echo.log)" = "$n0" ] && echo 1)"

jexec r $J $T system undo -c $D/titer.conf >/dev/null 2>&1
got=$(ask ping5)
ck "after the undo the client's datagram goes to the server directly" "$([ "$got" = echo:ping5 ] && grep -q '^10.99.1.2:[0-9]* ping5$' $D/echo.log && echo 1)"
# a listener on any address (*:PORT), one dual-stack socket: an IPv4 datagram comes with IPV6_PKTINFO of its
# IPv4-mapped destination, and is relayed as one to 0.0.0.0 (a dual-stack socket of FreeBSD gives it)
sed -i '' "s/^listen 0.0.0.0:$P quic/listen *:$P quic/" $D/titer.conf
jexec r $J $T system apply -c $D/titer.conf >/dev/null 2>&1
jexec r $J $T -c $D/titer.conf 2>>$D/run/error.log & sleep 2
got=$(ask ping6 40006)
ck "a listener on *:$P: the client's IPv4 datagram is answered from 10.99.2.2:443" "$([ "$got" = echo:ping6 ] && echo 1)"
ck "... relayed by titer" "$(grep -q '^10.99.2.1:[0-9]* ping6$' $D/echo.log && echo 1)"
p=$(cat $D/run/titer.pid); kill $p; i=0; while kill -0 $p 2>/dev/null && [ $i -lt 20 ]; do i=$((i+1)); sleep 0.5; done
ck "... and logged with the destination the client asked for" "$(grep -q ' 10.99.1.2:40006 10.99.2.2:443 .* udp ' $D/run/access.log && echo 1)"
jexec r $J $T system undo -c $D/titer.conf >/dev/null 2>&1

# keep_client_ip (titer as root): the flow's socket to the server is bound to the client's address (IP_BINDANY), and
# titer's ipfw rules (set 30, beside pf) take the server's answers to it to titer
[ $IPFW = loaded ] && { kenv -q net.inet.ip.fw.default_to_accept=1; kldload ipfw; }
sed -e "s/^listen \*:$P quic name=q$/listen 0.0.0.0:$P quic name=q keep_client_ip/" -e '/^user /d' \
    -e "s|^pid_file .*|pid_file $D/keep.pid|" -e "s|^access_log .*|access_log $D/keep-access.log|" $D/titer.conf > $D/keep.conf
out=$(jexec r $J $T system apply -c $D/keep.conf 2>&1); rc=$?
ck "keep_client_ip on a quic listener: the apply loads titer's ipfw rules for UDP" "$([ $rc = 0 ] && jexec r ipfw -S list 50-59 2>/dev/null | grep -q '^00055 set 30 skipto 58 ip4 from not me to any proto udp out not recv \* sockarg record-state :titer' && echo 1)"
jexec r $J $T -c $D/keep.conf 2>>$D/run/error.log & sleep 2
got=$(ask ping7 40007)
ck "keep_client_ip: the client's datagram is answered from 10.99.2.2:443" "$([ "$got" = echo:ping7 ] && echo 1)"
ck "... the server got it from the client's own address, relayed by titer" "$(grep -q '^10.99.1.2:[0-9]* ping7$' $D/echo.log && echo 1)"
p=$(cat $D/keep.pid); kill $p; i=0; while kill -0 $p 2>/dev/null && [ $i -lt 20 ]; do i=$((i+1)); sleep 0.5; done
ck "... and logged by titer with the destination the client asked for" "$(grep -q ' 10.99.1.2:40007 10.99.2.2:443 .* udp ' $D/keep-access.log && echo 1)"
jexec r $J $T system undo -c $D/keep.conf >/dev/null 2>&1
ck "the undo takes titer's ipfw rules back" "$([ -z "$(jexec r ipfw -S list 50-59 2>/dev/null)" ] && echo 1)"

# HTTP/3 through the quic listener: a real QUIC client and server (aioquic, tests/integ/h3peer.py), with the Python
# named by TITER_AIOQUIC_PYTHON (left out without it). The flow is classified by its Initial (proto quic, the name),
# decided by the rules, relayed to the server the client asked for and answered from its address.
PY=${TITER_AIOQUIC_PYTHON:-}
if [ -n "$PY" ] && "$PY" -c 'import aioquic' 2>/dev/null; then
    H3=$(cd "$(dirname "$0")/../integ" && pwd)/h3peer.py
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout $D/h3.key -out $D/h3.crt -days 2 \
        -subj /CN=h3.test -addext 'subjectAltName=DNS:*.h3.test' 2>/dev/null
    kill $(cat $D/echo.pid) 2>/dev/null; rm -f $D/echo.pid; sleep 0.5
    jexec s "$PY" "$H3" server $D/h3.crt $D/h3.key 10.99.2.2:443 > $D/h3.log 2>&1 & echo $! > $D/h3.pid
    i=0; while ! grep -q '^ready' $D/h3.log && [ $i -lt 40 ]; do i=$((i+1)); sleep 0.25; done
    printf 'host deny.h3.test -> deny\n* -> allow\n' > $D/rules.conf
    sed -i '' "s/^listen \*:$P quic/listen 0.0.0.0:$P quic/; s|^default allow|rules $D/rules.conf|" $D/titer.conf
    jexec r $J $T system apply -c $D/titer.conf >/dev/null 2>&1
    jexec r $J $T -c $D/titer.conf 2>>$D/run/error.log & sleep 2
    h3() { jexec c "$PY" "$H3" client "$1" 10.99.2.2 443 $D/h3.crt 5 2>/dev/null | head -c 300; }
    got=$(h3 ok.h3.test)
    ck "HTTP/3 (aioquic) through the quic listener: the server the client asked for answers, from its own address" \
        "$([ "$got" = 'ok.h3.test 10.99.2.2 443 10.99.2.1' ] && echo 1)"
    got=$(h3 deny.h3.test)
    ck "a name denied by a rule gets no answer, and the server sees nothing of it" \
        "$(case $got in ERROR*) ! grep -q deny.h3.test $D/h3.log && echo 1;; esac)"
    p=$(cat $D/run/titer.pid); kill $p; i=0; while kill -0 $p 2>/dev/null && [ $i -lt 20 ]; do i=$((i+1)); sleep 0.5; done
    ck "the access log names the flows as quic with the name of their Initial: the allowed one with its bytes (ended by the stop), the denied one denied" \
        "$(grep -q ' 10.99.2.2:443 ok.h3.test quic rule=2 stopped up=[1-9][0-9]* down=[1-9]' $D/run/access.log && \
           grep -q ' 10.99.2.2:443 deny.h3.test quic rule=1 denied ' $D/run/access.log && echo 1)"
    jexec r $J $T system undo -c $D/titer.conf >/dev/null 2>&1
    kill $(cat $D/h3.pid) 2>/dev/null; rm -f $D/h3.pid
else
    echo "skip HTTP/3: no aioquic for TITER_AIOQUIC_PYTHON (${PY:-unset})"
fi
[ $fail = 0 ] || { tail -20 $D/run/error.log; cat $D/echo.log $D/h3.log 2>/dev/null; tail -5 $D/run/access.log 2>/dev/null; exit 1; }
