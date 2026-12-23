#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
# OpenBSD, as root: listen ... quic behind pf (firewall yes; divert-to of UDP), titer as _titer, the reply sockets of
# its flows made by titer-opener(8). HTTP/3 (aioquic, tests/integ/h3peer.py) from a
# client in rdomain 71 to foreign addresses (10.77.0.10, 2001:db8::10; no host has them): the anchor diverts the
# Initial to the quic listener, titer classifies it (SNI, ALPN in the access log), the rule's upstream sends the flow
# to the server in rdomain 72, and the answers reach the client from the address it asked for. Also: a proto quic
# deny, the opener stopped (titer starts, the flows are dropped, served again once it runs), the anchor's guard (a
# socket of the opener outside a diverted flow reaches no one), UDP to a port outside firewall_quic_ports not
# diverted. The server's own addresses are this machine's (rdomain 72): a flow sent to them without an upstream is
# refused by the opener (logged), the reason the client asks for foreign addresses.
# usage: sh tests/openbsd/test_quic.sh [TITER [OPENER]]   (a test build: make PF_ANCHOR_TEST=titer-test titer titer-opener)
# The anchor titer of the host is never loaded or flushed here; its rules are compared before and after.
set -u
T=${1:-./titer}; case $T in /*) ;; *) T=$PWD/$T;; esac
O=${2:-$(dirname "$T")/titer-opener}; case $O in /*) ;; *) O=$PWD/$O;; esac
H=$(cd "$(dirname "$0")/.." && pwd)
A=titer-test
D=/var/run/titer-quictest
OD=/var/run/$A-opener
[ "$(id -u)" = 0 ] || { echo "test_quic.sh: needs root"; exit 2; }
"$T" -V | grep -q "^pf anchor: $A " || { echo "test_quic.sh: $T is not a test build of the anchor $A"; exit 2; }
python3 -c 'import aioquic' 2>/dev/null || { echo "test_quic.sh: needs py3-aioquic"; exit 2; }
live() { pfctl -a titer -sr 2>/dev/null | sha256; }
LIVE0=$(live)
rm -rf $D; mkdir -p $D/run; chmod 755 $D; chown _titer $D/run
grep -v '^[[:space:]]*load[[:space:]]' /etc/pf.conf > $D/pf.main0
{ cat $D/pf.main0; echo "anchor \"$A\""; echo "anchor \"$A-opener\""; } > $D/pf.main1
J="env TITER_JOURNAL=$D/changes.json"
fail=0 n=0
ck() { n=$((n+1)); if [ "$2" = 1 ]; then echo "ok   $1"; else echo "FAIL $1"; fail=$((fail+1)); fi; }
wait_for() { i=0; until eval "$1" || [ $i -ge $(($2 * 10)) ]; do i=$((i+1)); sleep 0.1; done; eval "$1"; }
R=$D/run
stop_titer() {
	[ -s $R/titer.pid ] || return 0
	p=$(cat $R/titer.pid); kill $p 2>/dev/null
	wait_for "! kill -0 $p 2>/dev/null" 5; rm -f $R/titer.pid
}
OP=
start_opener() { $O -u _titer -p 443,8453 & OP=$!; wait_for "test -S $OD/sock" 3; }
stop_opener() { [ -n "$OP" ] && kill $OP 2>/dev/null && wait $OP 2>/dev/null; OP=; }
cleanup() {
	stop_titer; stop_opener
	[ -n "${SRV:-}" ] && kill $SRV 2>/dev/null
	[ -n "${TIMER:-}" ] && { pkill -P $TIMER sleep; kill $TIMER; } 2>/dev/null; rm -f /var/run/titer-quictest.pf
	[ -f $D/changes.json ] && $J "$T" system undo -c $D/titer.conf >/dev/null 2>&1
	pfctl -q -f $D/pf.main0 2>/dev/null
	for v in 0 71 72; do pfctl -q -V $v -k 10.97.0.0/16 2>/dev/null; pfctl -q -V $v -k fd97::/16 2>/dev/null
	                     pfctl -q -V $v -k 10.77.0.0/16 2>/dev/null; pfctl -q -V $v -k 2001:db8::/32 2>/dev/null; done
	pfctl -q -a $A -F rules 2>/dev/null; pfctl -q -a $A -F Tables 2>/dev/null; pfctl -q -a $A-opener -F rules 2>/dev/null
	for i in pair72 pair74 pair71 pair73 lo71 lo72; do ifconfig $i destroy 2>/dev/null; done
	if [ "$(live)" = "$LIVE0" ]; then echo "ok   the live anchor titer is unchanged"; else echo "FAIL the live anchor titer changed"; fi
	rm -rf $D $OD
}
trap cleanup EXIT
trap 'exit 1' INT TERM
cp $D/pf.main0 /var/run/titer-quictest.pf
( sleep 600 && pfctl -q -f /var/run/titer-quictest.pf && pfctl -q -a $A -F rules; rm -f /var/run/titer-quictest.pf ) \
	</dev/null >/dev/null 2>&1 &
TIMER=$!

pairif() { ifconfig $1 create && ifconfig $1 rdomain $2 && ifconfig $1 inet $3 up && ifconfig $1 inet6 $4; }
pairif pair71 0 10.97.1.1/24 fd97:1::1/64 && pairif pair72 71 10.97.1.2/24 fd97:1::2/64 && ifconfig pair72 patch pair71 &&
pairif pair73 0 10.97.2.1/24 fd97:2::1/64 && pairif pair74 72 10.97.2.2/24 fd97:2::2/64 && ifconfig pair74 patch pair73 &&
ifconfig lo71 inet 127.0.0.1/8 up && ifconfig lo72 inet 127.0.0.1/8 up &&
route -qT71 add default 10.97.1.1 && route -qT72 add default 10.97.2.1 &&
route -qT71 add -inet6 default fd97:1::1 && route -qT72 add -inet6 default fd97:2::1 ||
	{ echo "test_quic.sh: network setup failed"; exit 2; }
wait_for '! ifconfig | grep -q tentative' 5 || { echo "test_quic.sh: IPv6 addresses stay tentative"; exit 2; }

openssl req -x509 -newkey rsa:2048 -nodes -keyout $D/k.pem -out $D/c.pem -days 2 -subj /CN=a.test.example \
	-addext subjectAltName=DNS:*.test.example >/dev/null 2>&1 || { echo "test_quic.sh: no certificate"; exit 2; }
chmod 644 $D/k.pem $D/c.pem
cp $H/integ/h3peer.py $D/h3peer.py
route -T72 exec python3 $D/h3peer.py server $D/c.pem $D/k.pem 10.97.2.2:443 '[fd97:2::2]:443' > $D/server.out 2>&1 &
SRV=$!
wait_for "grep -q ready $D/server.out" 10 || { echo "test_quic.sh: the HTTP/3 server did not start"; cat $D/server.out; exit 2; }
h3() { route -T71 exec python3 $D/h3peer.py client "$1" "$2" 443 $D/c.pem 4 2>&1; }
pfctl -q -f $D/pf.main1 || { echo "test_quic.sh: the main ruleset with anchor $A not loaded"; exit 2; }

cat > $D/rules <<RL
host blocked.test.example -> deny
host a.test.example proto quic alpn h3 -> upstream 10.97.2.2:443
host b.test.example -> upstream [fd97:2::2]:443
RL
cat > $D/titer.conf <<C
listen 10.97.1.1:299 quic name=q4
listen [fd97:1::1]:299 quic name=q6
listen 127.0.0.1:8453 dns name=d8453
firewall yes
firewall_interfaces pair71
firewall_quic_ports 443
rules $D/rules
default allow
user _titer
pid_file $R/titer.pid
access_log $R/access.log
error_log stderr
C
chmod 644 $D/rules $D/titer.conf
out=$($J "$T" system apply -c $D/titer.conf 2>&1); rc=$?
echo "$out" | sed 's/^/     /'
rules() { pfctl -a $A -sr 2>/dev/null; }
ck "the anchor diverts UDP 443 to the quic listener of each family" \
	"$([ $rc = 0 ] && rules | grep -q 'pass in quick on pair71 inet proto udp .* port = 443 .*divert-to 10.97.1.1 port 299' && rules | grep -q 'pass in quick on pair71 inet6 proto udp .* port = 443 .*divert-to fd97:1::1 port 299' && echo 1)"
ck "the anchor holds the guard of the opener's sockets for each family" \
	"$(rules | grep -Eq 'match out on rdomain 0 .*from \(pair71\).* tag titer_own' && rules | grep -Eq 'block return out quick on rdomain 0 inet proto udp .*received-on any .*tagged titer_own' && rules | grep -Eq 'block return out quick on rdomain 0 inet6 proto udp .*received-on any .*tagged titer_own' && echo 1)"
sed 's/^listen 10.97.1.1:299 quic name=q4$/listen 10.97.1.1:299 quic keep_client_ip name=q4/' $D/titer.conf > $D/kci.conf
out=$("$T" -t -c $D/kci.conf 2>&1)
ck "keep_client_ip on a quic listener is refused ($out)" "$(echo "$out" | grep -q 'keep_client_ip on a quic listener: not on OpenBSD' && echo 1)"
start_opener
$J "$T" -c $D/titer.conf 2>>$D/error.log &
wait_for "[ -s $R/titer.pid ] && fstat -p \$(cat $R/titer.pid) 2>/dev/null | grep -q ':299'" 5
ck "a dns listener on a port of the opener's -p (8453): the start names the conflict" \
	"$(wait_for "grep -q 'listener d8453 (udp port 8453): titer-opener.s guard refuses' $D/error.log" 3 && echo 1)"
# the machine's own UDP from an address made after the apply is not refused (the guard tags by interface)
ifconfig pair71 inet 10.97.1.77/32 alias
got=$(python3 -c 'import socket; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.bind(("10.97.1.77",5353))
try:
    s.sendto(b"x",("10.97.1.2",9)); print("sent")
except OSError as e: print(e.strerror)')
ifconfig pair71 inet 10.97.1.77 delete
ck "UDP of this machine from an address added after the apply passes ($got)" "$([ "$got" = sent ] && echo 1)"
ck "titer runs as _titer" "$([ "$(ps -o user= -p $(cat $R/titer.pid))" = _titer ] && echo 1)"

got=$(h3 a.test.example 10.77.0.10)
ck "HTTP/3 to 10.77.0.10: relayed to the upstream server, answered from the address asked for ($got)" \
	"$([ "$got" = "a.test.example 10.97.2.2 443 10.97.2.1" ] && echo 1)"
got=$(h3 b.test.example 2001:db8::10)
ck "HTTP/3 over IPv6 to 2001:db8::10 ($got)" "$([ "$got" = "b.test.example fd97:2::2 443 fd97:2::1" ] && echo 1)"
got=$(h3 blocked.test.example 10.77.0.10)
wait_for "grep -q 'blocked.test.example' $R/access.log" 3
ck "proto quic deny: no answer, the access log names the denial ($got)" \
	"$(echo "$got" | grep -q 'ERROR' && grep 'blocked.test.example' $R/access.log | grep -q ' rule=1 denied ' && echo 1)"
got=$(h3 a.test.example 10.97.2.2)
ck "no upstream, the server's address of this machine: the opener refuses it ($got)" \
	"$(echo "$got" | grep -q ERROR && wait_for "grep -q 'refuses the address' $D/error.log" 3 && echo 1)"
# the guard: a socket of the opener for a flow pf never diverted sends nothing, also from a port of -p that
# firewall_quic_ports does not name (8453)
cat > $D/spoof.py <<'P'
import socket, struct, array, ipaddress, sys
s = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET); s.settimeout(2); s.connect(sys.argv[1])
def req(op, l=None, lp=0, p=None, pp=0, fam=0):
    la = ipaddress.ip_address(l).packed.ljust(16, b"\0") if l else bytes(16)
    pa = ipaddress.ip_address(p).packed.ljust(16, b"\0") if p else bytes(16)
    return b"TOP1" + struct.pack(">HBBI", op, fam, 0, 1) + la + struct.pack(">H", lp) + pa + struct.pack(">H", pp)
s.send(req(3)); s.recv(64); s.recv(64)
s.send(req(1, "10.77.0.10", int(sys.argv[2]), "10.97.1.2", 5555, 4))
msg, anc, _, _ = s.recvmsg(64, socket.CMSG_SPACE(4))
fd = array.array("i"); fd.frombytes(anc[0][2][:4])
u = socket.socket(fileno=fd[0])
try:
    u.send(b"spoof"); print("sent")
except OSError as e:
    print(e.strerror)
P
chmod 644 $D/spoof.py
got=$(su -s /bin/sh _titer -c "python3 $D/spoof.py $OD/sock 443" 2>&1)
ck "the guard: a datagram of an opener's socket outside a diverted flow is refused ($got)" \
	"$([ "$got" = "Permission denied" ] && echo 1)"
got=$(su -s /bin/sh _titer -c "python3 $D/spoof.py $OD/sock 8453" 2>&1)
ck "the guard: also from a port of the opener's -p not in firewall_quic_ports ($got)" \
	"$([ "$got" = "Permission denied" ] && echo 1)"
# UDP to a port outside firewall_quic_ports: not diverted (titer sees nothing)
route -T71 exec python3 -c 'import socket; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.sendto(b"x",("10.77.0.10",8453))'
sleep 0.5
ck "UDP to port 8453 (not in firewall_quic_ports) is not diverted" "$(! grep -q ':8453 ' $R/access.log && echo 1)"
# the opener stopped: flows dropped with the reason, served again after its start
stop_opener
got=$(h3 a.test.example 10.77.0.10)
ck "the opener stopped: the flow is dropped ($got), the log names titer-opener" \
	"$(echo "$got" | grep -q ERROR && wait_for "grep -q 'titer-opener' $D/error.log" 3 && echo 1)"
start_opener
sleep 1.1
got=$(h3 a.test.example 10.77.0.10)
ck "the opener started again: served again ($got)" "$([ "$got" = "a.test.example 10.97.2.2 443 10.97.2.1" ] && echo 1)"
ck "titer is still running" "$(kill -0 $(cat $R/titer.pid) 2>/dev/null && echo 1)"
stop_titer
# a flow's access-log line is written at its end: the relayed flows end with titer
ck "the access log: proto quic, the SNI, the rule of ALPN h3 (rule=2), the upstream of each family" \
	"$(grep -q ' q4 10.97.1.2:[0-9]* 10.97.2.2:443 a.test.example quic rule=2 ' $R/access.log && grep -q ' q6 \[fd97:1::2\]:[0-9]* \[fd97:2::2\]:443 b.test.example quic rule=3 ' $R/access.log && echo 1)"
# titer started while no opener runs: it starts (TCP is not held back) and says why QUIC flows are dropped
stop_opener
$J "$T" -c $D/titer.conf 2>>$D/error.log &
wait_for "grep -q 'dropped until it runs' $D/error.log" 5
ck "no opener at the start: titer starts and logs the reason" \
	"$(wait_for "grep -q 'started 2 worker' $D/error.log && [ \$(grep -c 'started 2 worker' $D/error.log) = 2 ]" 3 && kill -0 $(cat $R/titer.pid 2>/dev/null) 2>/dev/null && grep -q 'dropped until it runs' $D/error.log && echo 1)"
stop_titer
$J "$T" system undo -c $D/titer.conf >/dev/null 2>&1
ck "undo: the anchor empty" "$([ -z "$(rules)" ] && echo 1)"
[ $fail = 0 ] || { echo "     error log:"; sed 's/^/     /' $D/error.log; echo "     access log:"; sed 's/^/     /' $R/access.log 2>/dev/null; }
echo "$n checks, $fail failed"
[ $fail = 0 ]
