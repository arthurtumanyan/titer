#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
# FreeBSD, as root: the LAN's connections through titer behind pf, over IPv4 and IPv6: real QUIC (HTTP/3, aioquic's
# client and server of tests/integ/h3peer.py) through quic listeners, and HTTP through transparent listeners.
# titer system apply loads the anchor titer with the UDP redirects (rdr-to the quic
# listeners, inet and inet6); titer reads the name and ALPN of each flow's Initial, decides it by the rules and relays
# it to the original destination (pf's state, DIOCNATLOOK) or to a rule's upstream. Names the rules allow complete
# their handshake and get the server's answer ("AUTHORITY ADDR PORT CLIENT"), a denied name gets nothing and the
# server sees nothing of it; the access log names the hosts and the IPv6 destinations. pf redirects IPv6 to the
# address of the interface a packet arrives on: one redirected to ::1 is dropped by the kernel there.
# vnet jails c (client 10.99.1.2, fd99:1::2), r (the router: its own pf, forwarding and titer) and s (the HTTP/3
# server on 10.99.2.2, 10.99.2.3 and fd99:2::2, port 443, and an HTTP server on 10.99.2.2 and fd99:2::2, port 80);
# the host's pf, forwarding and journal are never touched.
# Needs py-aioquic (pkg install py312-aioquic). tests/freebsd/test_pf_lan.sh [TITER]
set -u
T=${1:-./titer}; case $T in /*) ;; *) T=$PWD/$T;; esac
S=$(cd "$(dirname "$0")/../.." && pwd)
python3 -c 'import aioquic' 2>/dev/null || { echo "FAIL py-aioquic is needed (pkg install py312-aioquic)"; exit 1; }
D=/var/run/titer-pflan; rm -rf $D; mkdir -p $D; chmod 755 $D
E0= E1=
cleanup() {
    for f in srv.pid web.pid run/titer.pid; do [ -s $D/$f ] && kill $(cat $D/$f) 2>/dev/null; done
    sleep 1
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
jexec r ifconfig lo0 inet 127.0.0.1/8 up; jexec r ifconfig lo0 inet6 ::1/128
jexec r ifconfig $E0 inet 10.99.1.1/24 up; jexec r ifconfig $E1 inet 10.99.2.1/24 up
jexec r ifconfig $E0 inet6 fd99:1::1/64 no_dad; jexec r ifconfig $E1 inet6 fd99:2::1/64 no_dad
jexec c ifconfig $B0 inet 10.99.1.2/24 up; jexec c ifconfig $B0 inet6 fd99:1::2/64 no_dad
jexec c route -q add default 10.99.1.1; jexec c route -q add -inet6 default fd99:1::1
jexec s ifconfig $B1 inet 10.99.2.2/24 up; jexec s ifconfig $B1 inet 10.99.2.3/32 alias
jexec s ifconfig $B1 inet6 fd99:2::2/64 no_dad
jexec s route -q add default 10.99.2.1; jexec s route -q add -inet6 default fd99:2::1
for j in c r s; do jexec $j ifconfig lo0 up; done
jexec r sysctl -q net.inet.ip.forwarding=1 net.inet6.ip6.forwarding=1 >/dev/null

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout $D/k.pem -out $D/c.pem -days 2 \
    -subj /CN=a.test.example -addext subjectAltName=DNS:*.test.example 2>/dev/null
jexec s python3 $S/tests/integ/h3peer.py server $D/c.pem $D/k.pem 10.99.2.2:443 10.99.2.3:443 '[fd99:2::2]:443' \
    > $D/srv.log 2>&1 & echo $! > $D/srv.pid
mkdir -p $D/www; echo hello-from-s > $D/www/index.html
cat > $D/web.py <<P
import http.server, socket, threading, functools
h = functools.partial(http.server.SimpleHTTPRequestHandler, directory="$D/www")
class S6(http.server.ThreadingHTTPServer):
    address_family = socket.AF_INET6
a = http.server.ThreadingHTTPServer(("10.99.2.2", 80), h)
b = S6(("fd99:2::2", 80), h)
threading.Thread(target=b.serve_forever, daemon=True).start()
a.serve_forever()
P
jexec s python3 $D/web.py > $D/web.log 2>&1 & echo $! > $D/web.pid
i=0; while ! grep -q ready $D/srv.log 2>/dev/null && [ $i -lt 40 ]; do i=$((i+1)); sleep 0.25; done

cat > $D/rules <<C
host blocked.test.example -> deny log
host up.test.example -> upstream 10.99.2.3:443
host *.test.example proto quic alpn h3 -> allow log
listener t,t6 -> allow
C
cat > $D/titer.conf <<C
listen 0.0.0.0:4433 quic name=q
listen [::]:4433 quic name=q6
listen 0.0.0.0:18080 transparent name=t
listen [::]:18080 transparent name=t6
rules $D/rules
default deny
firewall yes
firewall_interfaces $E0
firewall_quic_ports 443
firewall_ports 80
forwarding yes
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
get() { jexec c python3 $S/tests/integ/h3peer.py client "$1" "$2" 443 $D/c.pem 4 2>&1 | tail -1; }
srv() { grep -c . $D/srv.log; }

sed "s/^firewall_interfaces .*/firewall_interfaces any/" $D/titer.conf > $D/any.conf
out=$($T -t -c $D/any.conf 2>&1); rc=$?
ck "firewall_interfaces any with an IPv6 listener on any address: refused, the reason given" "$([ $rc != 0 ] &&
    echo "$out" | grep -q 'pf redirects IPv6 to an address of the interface it arrives on, not to ::1' && echo 1)"
printf 'anchor "titer"\npass all\n' > $D/pf.conf; jexec r pfctl -q -f $D/pf.conf; jexec r pfctl -q -e 2>/dev/null
out=$(jexec r $J $T system apply -c $D/titer.conf 2>&1); rc=$?
echo "$out" | sed 's/^/     /'
ck "the apply loads the UDP redirects to the quic listeners: inet to 127.0.0.1, inet6 to the interface's own address" "$([ $rc = 0 ] &&
    rules | grep -q "pass in quick on $E0 inet proto udp .* port = https .*rdr-to 127.0.0.1 port 4433" &&
    rules | grep -q "pass in quick on $E0 inet6 proto udp .* port = https .*rdr-to ($E0) port 4433" && echo 1)"
ck "the TCP redirects: inet to 127.0.0.1, inet6 to the interface's own address" "$(
    rules | grep -q "pass in quick on $E0 inet proto tcp .* port = http .*rdr-to 127.0.0.1 port 18080" &&
    rules | grep -q "pass in quick on $E0 inet6 proto tcp .* port = http .*rdr-to ($E0) port 18080" && echo 1)"
ck "the HTTP/3 server is ready" "$(grep -q ready $D/srv.log && echo 1)"

jexec r $J $T -c $D/titer.conf 2>$D/run/error.log & sleep 2
got=$(get a.test.example 10.99.2.2)
ck "HTTP/3 over IPv4: the handshake completes and the server asked for answers ($got)" \
    "$([ "$got" = "a.test.example 10.99.2.2 443 10.99.2.1" ] && echo 1)"
got=$(get b.test.example fd99:2::2)
ck "HTTP/3 over IPv6: the same through the inet6 redirect ($got)" \
    "$([ "$got" = "b.test.example fd99:2::2 443 fd99:2::1" ] && echo 1)"
n=$(srv); got=$(get blocked.test.example 10.99.2.2)
ck "a denied name gets nothing ($got)" "$([ "$got" = "ERROR timeout" ] && echo 1)"
ck "... and the server sees nothing of it" "$([ "$(srv)" = "$n" ] && echo 1)"
ck "'log' on the deny rule logs the denial with the client" "$(grep -q 'blocked.test.example' $D/run/error.log &&
    grep 'blocked.test.example' $D/run/error.log | grep -q '10.99.1.2' && echo 1)"
got=$(get up.test.example 10.99.2.2)
ck "an upstream rule: the flow goes to the rule's upstream ($got)" \
    "$([ "$got" = "up.test.example 10.99.2.3 443 10.99.2.1" ] && echo 1)"
n=$(srv); got=$(get a.other.example 10.99.2.2)
ck "no rule matches: the default verdict (deny), nothing reaches the server" \
    "$([ "$got" = "ERROR timeout" ] && [ "$(srv)" = "$n" ] && echo 1)"
got=$(jexec c fetch -q -T 5 -o - http://10.99.2.2/index.html 2>&1)
ck "HTTP over IPv4 through the transparent listener ($got)" "$([ "$got" = hello-from-s ] && echo 1)"
got=$(jexec c fetch -q -T 5 -o - 'http://[fd99:2::2]/index.html' 2>&1)
ck "HTTP over IPv6 through the transparent listener ($got)" "$([ "$got" = hello-from-s ] && echo 1)"
ck "the server saw the router, not the client (relayed by titer)" "$(grep -q '^fd99:2::1 ' $D/web.log &&
    ! grep -q '^fd99:1::2 ' $D/web.log && grep -q '^10.99.2.1 ' $D/web.log && echo 1)"
ck "titer runs in capability mode" "$(procstat -s $(cat $D/run/titer.pid) | awk 'NR > 1 { print $10 }' | grep -q C && echo 1)"
p=$(cat $D/run/titer.pid); kill $p; i=0; while kill -0 $p 2>/dev/null && [ $i -lt 20 ]; do i=$((i+1)); sleep 0.5; done
ck "the access log names the host and the IPv4 destination" "$(grep -q ' 10.99.1.2:[0-9]* 10.99.2.2:443 a.test.example ' $D/run/access.log && echo 1)"
ck "... and the IPv6 destination" "$(grep -q ' \[fd99:1::2\]:[0-9]* \[fd99:2::2\]:443 b.test.example ' $D/run/access.log && echo 1)"
ck "the access log names the IPv6 destination of the TCP connection" "$(grep -q ' \[fd99:1::2\]:[0-9]* \[fd99:2::2\]:80 ' $D/run/access.log && echo 1)"
jexec r $J $T system undo -c $D/titer.conf >/dev/null 2>&1
ck "the undo removes the redirects" "$([ -z "$(rules)" ] && echo 1)"
[ $fail = 0 ] || { tail -20 $D/run/error.log; tail -8 $D/run/access.log 2>/dev/null; tail -5 $D/srv.log; exit 1; }
