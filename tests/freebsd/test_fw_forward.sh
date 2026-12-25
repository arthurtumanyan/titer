#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
# FreeBSD, as root: firewall_interfaces and firewall_forward allow, deny and deny strict of the pf anchor titer, as
# the clients and the server observe them. tests/freebsd/test_fw_forward.sh [TITER]
# vnet jails r (the router: its own pf, forwarding and titer), c (client 10.99.1.2 on the interface of
# firewall_interfaces), d (client 10.99.3.2 on another interface of r) and s (server 10.99.2.2); the host's pf,
# forwarding and journal are never touched (the test's journal is TITER_JOURNAL in its directory). The server logs
# each TCP connection, UDP datagram and packet of IP protocols 47 (GRE) and 253 it gets, with the peer's address.
# Checked: allow: TCP to a port titer takes reaches the server from the router (titer), another port from the client
# itself, and the client of the other interface reaches the taken port directly (only firewall_interfaces is taken);
# deny strict with firewall_bypass tcp/22 proto/253: TCP to another port and UDP refused at once and never at the
# server, GRE refused, protocol 253 and tcp/22 pass with the client's address, ping answered, a port forward of
# pf.conf (rdr pass) left alone, the other interface untouched; deny (not strict): GRE passes again, TCP is refused.
set -u
T=${1:-./titer}; case $T in /*) ;; *) T=$PWD/$T;; esac
D=/var/run/titer-fwforward; rm -rf $D; mkdir -p $D/run; chmod 755 $D; chown titer $D/run
E0= E1= E2=
cleanup() {
    [ -s $D/run/titer.pid ] && kill $(cat $D/run/titer.pid) 2>/dev/null
    for f in $D/srv.pid; do [ -s $f ] && kill $(cat $f) 2>/dev/null; done
    for i in $E0 $E1 $E2; do jexec r ifconfig $i destroy 2>/dev/null || ifconfig $i destroy 2>/dev/null; done
    jail -r c d r s 2>/dev/null
    rm -rf $D
}
trap cleanup EXIT
kldload -n pf if_epair
E0=$(ifconfig epair create); E1=$(ifconfig epair create); E2=$(ifconfig epair create)
B0=${E0%a}b; B1=${E1%a}b; B2=${E2%a}b
jail -c name=r persist vnet vnet.interface=$E0 vnet.interface=$E1 vnet.interface=$E2 path=/ host.hostname=r
jail -c name=c persist vnet vnet.interface=$B0 path=/ host.hostname=c allow.raw_sockets
jail -c name=d persist vnet vnet.interface=$B2 path=/ host.hostname=d allow.raw_sockets
jail -c name=s persist vnet vnet.interface=$B1 path=/ host.hostname=s allow.raw_sockets
# epair(4) passes checksum offload on: a client's segment arrives with its checksum not computed, which pf's check
# before a block return's reset fails (pf_return: pf_check_proto_cksum), so no reset is sent; with the checksums
# computed, as a real network card delivers them, it is (probe of 17 December 2026, FreeBSD 15.2)
for i in $E0 $E1 $E2; do jexec r ifconfig $i -txcsum -rxcsum -txcsum6 -rxcsum6; done
jexec c ifconfig $B0 -txcsum -rxcsum -txcsum6 -rxcsum6; jexec d ifconfig $B2 -txcsum -rxcsum -txcsum6 -rxcsum6
jexec s ifconfig $B1 -txcsum -rxcsum -txcsum6 -rxcsum6
jexec r ifconfig lo0 inet 127.0.0.1/8 up
jexec r ifconfig $E0 inet 10.99.1.1/24 up; jexec r ifconfig $E1 inet 10.99.2.1/24 up; jexec r ifconfig $E2 inet 10.99.3.1/24 up
jexec r sysctl -q net.inet.ip.forwarding=1 >/dev/null
for j in c d s; do jexec $j ifconfig lo0 inet 127.0.0.1/8 up; done
jexec c ifconfig $B0 inet 10.99.1.2/24 up; jexec c route -q add default 10.99.1.1
jexec d ifconfig $B2 inet 10.99.3.2/24 up; jexec d route -q add default 10.99.3.1
jexec s ifconfig $B1 inet 10.99.2.2/24 up; jexec s route -q add default 10.99.2.1

# the server: TCP 80 (an HTTP answer), 22, 8080, 8081; UDP 5000 (echo); IP protocols 47 and 253; each peer logged
cat > $D/srv.py <<'P'
import socket, select, sys, threading
log = open(sys.argv[1], "a", buffering=1)
def tcp(port):
    ls = socket.socket(); ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); ls.bind(("10.99.2.2", port)); ls.listen(16)
    while True:
        c, a = ls.accept(); log.write(f"tcp {port} {a[0]}\n")
        try:
            c.settimeout(2); c.recv(1024)
            c.sendall(b"HTTP/1.0 200 OK\r\nContent-Length: 13\r\n\r\nhello-from-s\n" if port == 80 else b"hi\n")
        except OSError:
            pass
        c.close()
def udp():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("10.99.2.2", 5000))
    while True:
        d, a = s.recvfrom(2048); log.write(f"udp 5000 {a[0]}\n"); s.sendto(b"echo:" + d, a)
def raw(proto):
    s = socket.socket(socket.AF_INET, socket.SOCK_RAW, proto)
    while True:
        d, a = s.recvfrom(2048); log.write(f"ip {proto} {a[0]}\n")
for p in (80, 22, 8080, 8081):
    threading.Thread(target=tcp, args=(p,), daemon=True).start()
threading.Thread(target=udp, daemon=True).start()
for p in (47, 253):
    threading.Thread(target=raw, args=(p,), daemon=True).start()
print("ready", flush=True)
threading.Event().wait()
P
# a client: tcp PORT [ADDR] (prints the answer or nothing), udp PORT (the echo or nothing), ip PROTO (sends one packet)
cat > $D/cli.py <<'P'
import socket, sys
k, a = sys.argv[1], sys.argv[3] if len(sys.argv) > 3 else "10.99.2.2"
try:
    if k == "tcp":
        s = socket.create_connection((a, int(sys.argv[2])), 3); s.sendall(b"GET / HTTP/1.0\r\n\r\n"); s.settimeout(3)
        print(s.recv(1024).decode(errors="replace").splitlines()[-1])
    elif k == "udp":
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(2); s.sendto(b"x", (a, int(sys.argv[2])))
        print(s.recvfrom(100)[0].decode())
    elif k == "ip":
        s = socket.socket(socket.AF_INET, socket.SOCK_RAW, int(sys.argv[2])); s.sendto(b"\0" * 8, (a, 0))
except OSError as e:
    print("error", e.__class__.__name__)
P
: > $D/seen
jexec s python3 -I $D/srv.py $D/seen > $D/srv.out 2>&1 & echo $! > $D/srv.pid
i=0; until grep -q ready $D/srv.out || [ $i -ge 100 ]; do i=$((i+1)); sleep 0.1; done

fail=0
ck() { if [ "$2" = 1 ]; then echo "ok   $1"; else echo "FAIL $1 (got: ${got:-})"; fail=1; fi; }
within() { n=$1; shift; while [ "$n" -gt 0 ]; do "$@" && return 0; sleep 0.1; n=$((n-1)); done; "$@"; }
cli() { j=$1; shift; jexec $j python3 -I $D/cli.py "$@" 2>/dev/null; }
seen() { grep -c "^$1\$" $D/seen; }            # how many times the server logged "KIND PORT PEER"
J="env TITER_JOURNAL=$D/changes.json"
conf() {
    cat > $D/titer.conf <<C
listen 0.0.0.0:299 transparent name=lan
firewall yes
firewall_interfaces $E0
firewall_ports 80
forwarding ipv4
default allow
user titer
pid_file $D/run/titer.pid
access_log $D/run/access.log
error_log stderr
$1
C
    jexec r $J $T system apply -c $D/titer.conf >/dev/null || echo "apply failed"
}
start() {
    rm -f $D/run/titer.pid
    jexec r $J $T -c $D/titer.conf 2>>$D/run/error.log &
    within 50 eval '[ -s $D/run/titer.pid ] && jexec r sockstat -4l -p 299 | grep -qE ":299( |\$)"'
}
stop() { kill $(cat $D/run/titer.pid) 2>/dev/null; within 50 eval '! jexec r sockstat -4l -p 299 | grep -qE ":299( |\$)"'; }

printf 'anchor "titer"\npass all\n' > $D/pf.conf
jexec r pfctl -q -f $D/pf.conf; jexec r pfctl -q -e 2>/dev/null

# ---- allow --------------------------------------------------------------------------------------------------------
conf "firewall_forward allow"
start
got=$(cli c tcp 80)
ck "allow: the client's port 80 is taken by titer (the server sees the router)" \
   "$([ "$got" = hello-from-s ] && [ $(seen 'tcp 80 10.99.2.1') = 1 ] && [ $(seen 'tcp 80 10.99.1.2') = 0 ] && echo 1)"
got=$(cli c tcp 8080)
ck "allow (L-FW-05): a port titer does not take is forwarded, the server sees the client" \
   "$([ "$got" = hi ] && [ $(seen 'tcp 8080 10.99.1.2') = 1 ] && echo 1)"
got=$(cli c udp 5000)
ck "allow: UDP is forwarded" "$([ "$got" = echo:x ] && [ $(seen 'udp 5000 10.99.1.2') = 1 ] && echo 1)"
got=$(cli d tcp 80)
ck "allow (L-FW-02): port 80 of a client on another interface is not taken (the server sees that client)" \
   "$([ "$got" = hello-from-s ] && [ $(seen 'tcp 80 10.99.3.2') = 1 ] && [ $(seen 'tcp 80 10.99.2.1') = 1 ] && echo 1)"
stop

# ---- deny strict ----------------------------------------------------------------------------------------------------
# a port forward of pf.conf on the clients' interface (rdr pass: pf filters it no more, the anchor included)
printf 'rdr pass on %s inet proto tcp to 10.99.1.1 port 2222 -> 10.99.2.2 port 8081\nanchor "titer"\npass all\n' $E0 > $D/pf.conf
jexec r pfctl -q -f $D/pf.conf
conf "firewall_forward deny strict
firewall_bypass tcp/22 proto/253"
start
t0=$(date +%s); got=$(cli c tcp 8080); t1=$(date +%s)
ck "deny strict: TCP to another port refused at once (a reset), nothing at the server" \
   "$([ "$got" = "error ConnectionRefusedError" ] && [ $((t1 - t0)) -le 1 ] && [ $(seen 'tcp 8080 10.99.1.2') = 1 ] && echo 1)"
got=$(cli c udp 5000)
ck "deny strict: UDP refused, nothing at the server" "$([ "$got" != echo:x ] && [ $(seen 'udp 5000 10.99.1.2') = 1 ] && echo 1)"
cli c ip 47; cli c ip 253; cli c ip 253
ck "deny strict (L-FW-07): GRE refused, the bypassed protocol 253 passes with the client's address" \
   "$(within 30 eval '[ $(seen "ip 253 10.99.1.2") -ge 1 ]' && [ $(seen 'ip 47 10.99.1.2') = 0 ] && echo 1)"
got=$(cli c tcp 22)
ck "deny strict: firewall_bypass tcp/22 passes with the client's address" "$([ "$got" = hi ] && [ $(seen 'tcp 22 10.99.1.2') = 1 ] && echo 1)"
ck "deny strict: ping is answered (ICMP always passes)" "$(jexec c ping -c 1 -t 3 10.99.2.2 >/dev/null 2>&1 && echo 1)"
got=$(cli c tcp 2222 10.99.1.1)
ck "deny strict: a port forward of pf.conf (rdr pass) on the clients' interface is left alone" \
   "$([ "$got" = hi ] && [ $(seen 'tcp 8081 10.99.1.2') = 1 ] && echo 1)"
got=$(cli c tcp 80)
ck "deny strict: port 80 still taken by titer" "$([ "$got" = hello-from-s ] && [ $(seen 'tcp 80 10.99.2.1') = 2 ] && echo 1)"
got=$(cli d tcp 8080); cli d ip 47
ck "deny strict (L-FW-02): a client on another interface is not refused (TCP, GRE)" \
   "$([ "$got" = hi ] && [ $(seen 'tcp 8080 10.99.3.2') = 1 ] && within 30 eval '[ $(seen "ip 47 10.99.3.2") = 1 ]' && echo 1)"
stop

# ---- deny (not strict) ----------------------------------------------------------------------------------------------
conf "firewall_forward deny
firewall_bypass tcp/22"
start
cli c ip 47
ck "deny: GRE passes again (only TCP and UDP are refused)" "$(within 30 eval '[ $(seen "ip 47 10.99.1.2") = 1 ]' && echo 1)"
got=$(cli c tcp 8080)
ck "deny: TCP to another port still refused" "$([ "$got" = "error ConnectionRefusedError" ] && [ $(seen 'tcp 8080 10.99.1.2') = 1 ] && echo 1)"
stop
jexec r $J $T system undo -c $D/titer.conf >/dev/null
ck "undo: the anchor empty" "$([ -z "$(jexec r pfctl -a titer -sr 2>/dev/null)" ] && echo 1)"
[ $fail = 0 ] || { tail -20 $D/run/error.log; cat $D/seen; }
exit $fail
