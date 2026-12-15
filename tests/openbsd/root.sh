#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
# Root-only runtime check of titer on OpenBSD (docs/openbsd/STATUS.md "Verified as root"): pf divert-to for
# transparent and tproxy listeners (IPv4 and IPv6), keep_client_ip with SO_BINDANY and divert-reply, the
# switch to an unprivileged user after privileged ports are bound, pledge and unveil after that switch, and a
# dns listener on 0.0.0.0 and [::] that answers from the address each query came to.
#
# A test network is made of pair(4) interfaces: a client in rdomain 11 (10.99.1.2, fd99:1::2), a server in
# rdomain 12 (10.99.2.2, fd99:2::2), titer in rdomain 0 between them (10.99.1.1 and 10.99.2.1). pf rules are
# loaded only into the anchor "titer-test", hooked into a copy of the running /etc/pf.conf; at the end
# /etc/pf.conf is loaded again, the test's states killed, the interfaces destroyed and the anchor flushed, so
# that pf removes it. No sysctl is changed (no
# forwarding is needed: diverted connections end on this machine). Nothing is written to /etc.
# usage, as root: sh tests/openbsd/root.sh [TREE] [USER]   (TREE: the built tree, default ~/titer-oss;
# USER: an existing unprivileged user for the switch, default _titer)
# Needs python3 and curl.
T=${1:-$HOME/titer-oss}
U=${2:-_titer}
S=/tmp/titer-root-test
A=titer-test
pass=0 fail=0
ok()  { pass=$((pass+1)); echo "PASS $*"; }
bad() { fail=$((fail+1)); echo "FAIL $*"; }
chk() { d=$1; shift; if "$@"; then ok "$d"; else bad "$d"; fi; }
[ "$(id -u)" = 0 ] || { echo "root.sh: needs root"; exit 2; }
id "$U" >/dev/null 2>&1 || { echo "root.sh: user $U does not exist"; exit 2; }

cleanup() {
	[ -n "$TP1" ] && kill "$TP1" 2>/dev/null
	[ -n "$TP2" ] && kill "$TP2" 2>/dev/null
	pkill -f "$S/srv.py" 2>/dev/null
	sleep 1
	pfctl -f /etc/pf.conf >/dev/null 2>&1 || echo "root.sh: /etc/pf.conf could not be loaded again"
	# the test's states (also those of rdomains 11 and 12) hold the anchor's rules and the interfaces: pf
	# removes the anchor only once they are gone
	for v in 0 11 12; do
		for n in 10.99.0.0/16 fd99::/16; do
			z=0.0.0.0/0; case $n in *:*) z=::/0;; esac
			pfctl -q -V $v -k $n; pfctl -q -V $v -k $z -k $n
		done
	done 2>/dev/null
	for i in pair1 pair3 pair0 pair2 lo11 lo12; do ifconfig $i destroy 2>/dev/null; done
	# killed states are freed by pf's purge about a second later; then the flushed anchor goes too
	for t in 1 2 3 4 5 6 7 8 9 10; do
		sleep 1
		pfctl -a "$A" -F all >/dev/null 2>&1
		pfctl -sA | grep -q "$A" || break
	done
	pfctl -sA | grep -q "$A" && echo "root.sh: the pf anchor $A is still there"
}
trap cleanup EXIT
trap 'exit 1' INT TERM

rm -rf "$S"; mkdir -p "$S"; chmod 755 "$S"

# the test network
pairif() {     # pairif IF RDOMAIN IPV4/LEN IPV6/LEN
	ifconfig $1 create && ifconfig $1 rdomain $2 && ifconfig $1 inet $3 up && ifconfig $1 inet6 $4
}
pairif pair0 0 10.99.1.1/24 fd99:1::1/64 &&
ifconfig pair0 inet 10.99.1.3/32 alias && ifconfig pair0 inet6 fd99:1::3/128 &&
pairif pair1 11 10.99.1.2/24 fd99:1::2/64 &&
ifconfig pair1 patch pair0 &&
pairif pair2 0 10.99.2.1/24 fd99:2::1/64 && pairif pair3 12 10.99.2.2/24 fd99:2::2/64 &&
ifconfig pair3 patch pair2 &&
ifconfig lo11 inet 127.0.0.1/8 up && ifconfig lo12 inet 127.0.0.1/8 up &&
route -qT11 add default 10.99.1.1 && route -qT11 add -inet6 default fd99:1::1 &&
route -qT12 add default 10.99.2.1 && route -qT12 add -inet6 default fd99:2::1 || { echo "root.sh: network setup failed"; exit 2; }
sleep 3     # IPv6 duplicate address detection

# pf: the running configuration and an anchor for the test rules
{ cat /etc/pf.conf; echo "anchor \"$A\""; } > "$S/pf.main"
cat > "$S/pf.anchor" <<'EOF'
pass in quick on pair0 inet  proto tcp to 10.99.2.2 port 8080 divert-to 127.0.0.1 port 18080
pass in quick on pair0 inet6 proto tcp to fd99:2::2 port 8080 divert-to ::1 port 18080
pass in quick on pair0 inet  proto tcp to 10.99.2.2 port 8081 divert-to 127.0.0.1 port 18081
pass in quick on pair0 inet6 proto tcp to fd99:2::2 port 8081 divert-to ::1 port 18081
pass out quick on pair2 proto tcp from { 10.99.1.2 fd99:1::2 } to port 8081 divert-reply
EOF
pfctl -f "$S/pf.main" && pfctl -a "$A" -f "$S/pf.anchor" || { echo "root.sh: pf rules not loaded"; exit 2; }
chk "pf anchor $A loaded" test "$(pfctl -a $A -sr | grep -c divert)" -eq 6

# the server: answers with the address it sees the client at
cat > "$S/srv.py" <<'EOF'
import socket, sys, threading
def serve(fam, addr, port):
    s = socket.socket(fam, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((addr, port)); s.listen(16)
    while True:
        c, a = s.accept()
        try:
            c.recv(4096)
            b = ("peer=%s\n" % a[0]).encode()
            c.sendall(b"HTTP/1.0 200 OK\r\nContent-Length: %d\r\n\r\n" % len(b) + b)
        finally:
            c.close()
for fam, addr in ((socket.AF_INET, "10.99.2.2"), (socket.AF_INET6, "fd99:2::2")):
    for port in (8080, 8081):
        threading.Thread(target=serve, args=(fam, addr, port), daemon=True).start()
threading.Event().wait()
EOF
route -T12 exec python3 "$S/srv.py" > "$S/srv.log" 2>&1 &
sleep 1

cat > "$S/rules" <<'EOF'
client 10.99.0.0/16 -> allow
client fd99::/16 -> allow
client 127.0.0.0/8 -> allow
EOF

# 1. started as root, privileged ports bound, then the switch to $U; pledge and unveil after it. The admin
# socket and the pid file in a directory of $U's (as /var/run/titer of rc.d): the socket bound as $U
install -d -o "$U" -g "$(id -gn "$U")" -m 750 "$S/run"
cat > "$S/t1.conf" <<EOF
listen 127.0.0.1:18080 transparent name=tr4
listen [::1]:18080 transparent name=tr6
listen 0.0.0.0:80 proxy name=http80
listen 0.0.0.0:53 dns name=dns4
listen [::]:53 dns name=dns6
dns_upstream 127.0.0.1:15354
open_proxy yes
rules $S/rules
default deny
user $U
access_log $S/t1.access.log
admin_socket $S/run/ctl.sock
pid_file $S/run/t1.pid
seccomp yes
landlock yes
log_level info
EOF
"$T/titer" -t -c "$S/t1.conf" > "$S/t1.t" 2>&1
chk "titer -t (root start, user $U)" test $? -eq 0
"$T/titer" -c "$S/t1.conf" > "$S/t1.log" 2>&1 &
TP1=$!
sleep 2
chk "titer 1 is running" kill -0 $TP1
chk "titer 1 runs as $U after the switch" test "$(ps -o user= -p $TP1 | tr -d ' ')" = "$U"
chk "titer 1 log: the switch" grep -q "running as user $U" "$S/t1.log"
chk "titer 1 log: pledge" grep -q pledge "$S/t1.log"
chk "titer 1 log: unveil" grep -q unveil "$S/t1.log"
chk "admin socket in a directory of $U's is $U's" test "$(stat -f %Su "$S/run/ctl.sock")" = "$U"
chk "titerctl stats as root" sh -c "'$T/titer' ctl -s '$S/run/ctl.sock' stats | grep -q uptime"
chk "titerctl stats as $U" su -s /bin/sh "$U" -c "'$T/titer' ctl -s '$S/run/ctl.sock' stats | grep -q uptime"
chk "port 80 open after the switch" sh -c "fstat -p $TP1 | grep -q '\*:80'"
chk "port 53 open after the switch" sh -c "fstat -p $TP1 | grep -q '\*:53'"

# transparent: the original destination from getsockname(2) of the diverted connection
r=$(route -T11 exec curl -s -m 5 http://10.99.2.2:8080/)
chk "transparent IPv4 via divert-to: answered ($r)" test "$r" = "peer=10.99.2.1"
r=$(route -T11 exec curl -s -m 5 'http://[fd99:2::2]:8080/')
chk "transparent IPv6 via divert-to: answered ($r)" test "$r" = "peer=fd99:2::1"
sleep 1
chk "access log: IPv4 original destination" grep -q '10\.99\.2\.2:8080' "$S/t1.access.log"
chk "access log: IPv6 original destination" grep -qi 'fd99:2::2\]:8080' "$S/t1.access.log"
chk "access log: listener names" sh -c "grep -q tr4 $S/t1.access.log && grep -q tr6 $S/t1.access.log"

# HTTP proxy on port 80 (bound as root, served as $U)
r=$(route -T11 exec curl -s -m 5 -x http://10.99.1.1:80 http://10.99.2.2:8080/)
chk "proxy on port 80 after the switch ($r)" test "$r" = "peer=10.99.2.1"

# dns on 0.0.0.0 and [::]: the answer comes from the address queried (a connected socket drops others);
# 10.99.1.3 and fd99:1::3 are second addresses of pair0, which the route would not pick as the source.
# With net.inet.ip.forwarding=0 OpenBSD takes a packet only for an address of the interface it came in on,
# so the queries go to addresses of pair0.
cat > "$S/dnsq.py" <<'EOF'
import socket, sys
fam = socket.AF_INET6 if ":" in sys.argv[1] else socket.AF_INET
s = socket.socket(fam, socket.SOCK_DGRAM); s.settimeout(4)
s.connect((sys.argv[1], 53))
s.send(bytes.fromhex("123401000001000000000000076578616d706c6503636f6d0000010001"))
try:
    d = s.recv(512); print("answer id=%s rcode=%d" % (d[:2].hex(), d[3] & 15))
except Exception as e:
    print("none", e); sys.exit(1)
EOF
chk "dns 0.0.0.0: query to 10.99.1.1 answered from it" route -T11 exec python3 "$S/dnsq.py" 10.99.1.1
chk "dns 0.0.0.0: query to 10.99.1.3 (second address) answered from it" route -T11 exec python3 "$S/dnsq.py" 10.99.1.3
chk "dns [::]: query to fd99:1::1 answered from it" route -T11 exec python3 "$S/dnsq.py" fd99:1::1
chk "dns [::]: query to fd99:1::3 (second address) answered from it" route -T11 exec python3 "$S/dnsq.py" fd99:1::3
chk "dns 0.0.0.0: query to 127.0.0.1" python3 "$S/dnsq.py" 127.0.0.1

# reload after the switch and under pledge/unveil
kill -HUP $TP1; sleep 2
chk "titer 1 alive after SIGHUP" kill -0 $TP1
r=$(route -T11 exec curl -s -m 5 http://10.99.2.2:8080/)
chk "transparent after reload ($r)" test "$r" = "peer=10.99.2.1"
kill $TP1; wait $TP1; st=$?; TP1=
chk "titer 1 stopped with status 0 ($st)" test $st -eq 0
chk "admin socket and pid file removed by $U at the stop" test -z "$(ls "$S/run")"
chk "titer 1: no core file" sh -c "! ls $S/*.core /titer.core 2>/dev/null | grep -q ."

# 2. keep_client_ip: SO_BINDANY as root (no user), answers through divert-reply
cat > "$S/t2.conf" <<EOF
listen 127.0.0.1:18081 tproxy keep_client_ip name=kc4
listen [::1]:18081 tproxy keep_client_ip name=kc6
rules $S/rules
default deny
access_log $S/t2.access.log
pid_file $S/t2.pid
seccomp yes
landlock yes
log_level info
EOF
"$T/titer" -c "$S/t2.conf" > "$S/t2.log" 2>&1 &
TP2=$!
sleep 2
chk "titer 2 is running" kill -0 $TP2
r=$(route -T11 exec curl -s -m 5 http://10.99.2.2:8081/)
chk "keep_client_ip IPv4: the server sees the client ($r)" test "$r" = "peer=10.99.1.2"
r=$(route -T11 exec curl -s -m 5 'http://[fd99:2::2]:8081/')
chk "keep_client_ip IPv6: the server sees the client ($r)" test "$r" = "peer=fd99:1::2"
chk "titer 2 alive (pledge allowed SO_BINDANY)" kill -0 $TP2
kill $TP2; wait $TP2; st=$?; TP2=
chk "titer 2 stopped with status 0 ($st)" test $st -eq 0

# 3. keep_client_ip together with user: refused
sed 's/^log_level.*/user '"$U"'/' "$S/t2.conf" > "$S/t3.conf"
"$T/titer" -c "$S/t3.conf" > "$S/t3.log" 2>&1 &
TP3=$!; sleep 2; kill $TP3 2>/dev/null
chk "keep_client_ip with user refused" grep -q 'keep_client_ip binds' "$S/t3.log"

echo "root.sh: $pass passed, $fail failed"
[ $fail -eq 0 ]
