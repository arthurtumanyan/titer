#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
# OpenBSD, as root: titer system apply, show, status and undo with pf (firewall yes), on a test network of pair(4)
# interfaces. usage: sh tests/openbsd/test_system_apply.sh [TITER]   (TITER: a test build, make PF_ANCHOR_TEST=titer-test)
#
# The build must load the anchor titer-test (titer -V names it): pf has one ruleset for the machine and every
# rdomain, and the anchor titer of a router in service is its live LAN firewall, never loaded, flushed or replaced here. The
# main ruleset is made to call titer-test while the test runs (/etc/pf.conf without its "load anchor" lines, which
# would load the other anchors again, and with anchor "titer-test" added; the file is not changed) and loaded again
# the same way without that line at the end; the anchor titer's rules are compared before and after. A timer puts
# the main ruleset and net.inet6.ip6.forwarding back should the test be killed.
#
# Network: router (titer, rdomain 0) pair51 10.97.1.1/24 (firewall_interfaces) and pair55 10.97.3.1/24 (not named),
# pair53 10.97.2.1/24; client rdomain 51 (10.97.1.2), second client rdomain 53 (10.97.3.2), server rdomain 52
# (10.97.2.2: TCP 80, 22, 443, 8080, UDP 9999, IP protocols 47 and 253, each answer or record names the peer).
# net.inet.ip.forwarding is the machine's (a router in service has it on): the test sets forwarding yes and checks the
# change of net.inet6.ip6.forwarding, 0 before the test, taken back by the undo. Needs python3 and curl.
set -u
T=${1:-./titer}; case $T in /*) ;; *) T=$PWD/$T;; esac
A=titer-test
D=/var/run/titer-sysapply
U=_titer
[ "$(id -u)" = 0 ] || { echo "test_system_apply.sh: needs root"; exit 2; }
"$T" -V | grep -q "^pf anchor: $A " || { echo "test_system_apply.sh: $T is not a test build of the anchor $A (make PF_ANCHOR_TEST=$A)"; exit 2; }
[ "$(sysctl -n net.inet6.ip6.forwarding)" = 0 ] || { echo "test_system_apply.sh: net.inet6.ip6.forwarding is not 0"; exit 2; }
live() { pfctl -a titer -sr 2>/dev/null | sha256; }
LIVE0=$(live)
rm -rf $D $D-system; mkdir -p $D/run; chmod 755 $D; chown $U $D/run
grep -v '^[[:space:]]*load[[:space:]]' /etc/pf.conf > $D/pf.main0
# TCP to the server's port 443 leaves without a state of its own (no state): a connection forwarded before the
# apply is then told from titer's by the mark of the anchor's rules alone, not by a missing outbound state
{ cat $D/pf.main0; echo "pass out quick on pair53 proto tcp to port 443 no state"; echo "anchor \"$A\""; } > $D/pf.main1
J="env TITER_JOURNAL=$D/changes.json"
fail=0 n=0
ck() { n=$((n+1)); if [ "$2" = 1 ]; then echo "ok   $1"; else echo "FAIL $1"; fail=$((fail+1)); fi; }
restore_pf() {
	pfctl -q -f $D/pf.main0 2>/dev/null
	for v in 0 51 52 53 57 58; do pfctl -q -V $v -k 10.97.0.0/16 2>/dev/null; pfctl -q -V $v -k 0.0.0.0/0 -k 10.97.0.0/16 2>/dev/null; done
	pfctl -q -a $A -F rules 2>/dev/null; pfctl -q -a $A -F Tables 2>/dev/null
}
cleanup() {
	[ -s $D/run/titer.pid ] && kill $(cat $D/run/titer.pid) 2>/dev/null
	[ -n "${SRV:-}" ] && kill $SRV 2>/dev/null
	[ -n "${HOLD:-}" ] && kill $HOLD 2>/dev/null
	kill ${HOLD57:-} ${OWN:-} 2>/dev/null; ifconfig pair51 inet 10.97.1.50 delete 2>/dev/null
	[ -n "${TIMER:-}" ] && { pkill -P $TIMER sleep; kill $TIMER; } 2>/dev/null; rm -f /var/run/titer-sysapply.pf
	sleep 1
	[ -f $D/changes.json ] && $J "$T" system undo -c $D/titer.conf >/dev/null 2>&1
	sysctl -q net.inet6.ip6.forwarding=0 >/dev/null
	restore_pf
	for i in pair52 pair54 pair56 pair58 pair51 pair53 pair55 pair57 pair59 lo51 lo52 lo53 lo57 lo58; do ifconfig $i destroy 2>/dev/null; done
	if [ "$(live)" = "$LIVE0" ]; then echo "ok   the live anchor titer is unchanged"; else echo "FAIL the live anchor titer changed"; fi
	rm -rf $D $D-system
}
trap cleanup EXIT
trap 'exit 1' INT TERM
# the rollback should the test be killed (its own session: killed by the cleanup)
cp $D/pf.main0 /var/run/titer-sysapply.pf
( sleep 900 && pfctl -q -f /var/run/titer-sysapply.pf && pfctl -q -a $A -F rules; sysctl -q net.inet6.ip6.forwarding=0
  rm -f /var/run/titer-sysapply.pf ) </dev/null >/dev/null 2>&1 &
TIMER=$!

pairif() { ifconfig $1 create && ifconfig $1 rdomain $2 && ifconfig $1 inet $3 up; }
pairif pair51 0 10.97.1.1/24 && pairif pair52 51 10.97.1.2/24 && ifconfig pair52 patch pair51 &&
pairif pair53 0 10.97.2.1/24 && pairif pair54 52 10.97.2.2/24 && ifconfig pair54 patch pair53 &&
pairif pair55 0 10.97.3.1/24 && pairif pair56 53 10.97.3.2/24 && ifconfig pair56 patch pair55 &&
ifconfig lo51 inet 127.0.0.1/8 up && ifconfig lo52 inet 127.0.0.1/8 up && ifconfig lo53 inet 127.0.0.1/8 up &&
route -qT51 add default 10.97.1.1 && route -qT52 add default 10.97.2.1 && route -qT53 add default 10.97.3.1 ||
	{ echo "test_system_apply.sh: network setup failed"; exit 2; }

cat > $D/srv.py <<'EOF'
import socket, sys, threading
log = open(sys.argv[1], "a", buffering=1)
def tcp(port):
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("10.97.2.2", port)); s.listen(16)
    while True:
        c, a = s.accept()
        log.write("tcp %d %s\n" % (port, a[0]))
        if port == 80:
            try:
                c.settimeout(3); c.recv(4096)
                b = ("hello-from-s %s\n" % a[0]).encode()
                c.sendall(b"HTTP/1.0 200 OK\r\nContent-Length: %d\r\n\r\n" % len(b) + b)
            except OSError:
                pass
            c.close()
        else:
            threading.Thread(target=lambda c=c: (c.recv(1), c.close()), daemon=True).start()
def udp():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("10.97.2.2", 9999))
    while True:
        d, a = s.recvfrom(2048); log.write("udp 9999 %s\n" % a[0])
def raw(proto):
    s = socket.socket(socket.AF_INET, socket.SOCK_RAW, proto)
    while True:
        d, a = s.recvfrom(2048); log.write("proto %d %s\n" % (proto, a[0]))
for p in (80, 22, 443, 8080):
    threading.Thread(target=tcp, args=(p,), daemon=True).start()
threading.Thread(target=udp, daemon=True).start()
for p in (47, 253):
    threading.Thread(target=raw, args=(p,), daemon=True).start()
threading.Event().wait()
EOF
route -T52 exec python3 $D/srv.py $D/srv.log >/dev/null 2>&1 & SRV=$!
# sends: udp PORT | proto N, from the rdomain it runs in
cat > $D/send.py <<'EOF'
import socket, sys
if sys.argv[1] == "udp":
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.sendto(b"x", ("10.97.2.2", int(sys.argv[2])))
else:
    s = socket.socket(socket.AF_INET, socket.SOCK_RAW, int(sys.argv[2])); s.sendto(b"xxxxxxxx", ("10.97.2.2", 0))
EOF
# a server of the router's own on ADDRESS:80: answers "own PEER" and holds the connection until the peer closes
cat > $D/own.py <<'EOF'
import socket, sys
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind((sys.argv[1], 80)); s.listen(8)
while True:
    c, a = s.accept()
    try:
        c.settimeout(60); c.recv(4096)
        b = ("own %s" % a[0]).encode()
        c.sendall(b"HTTP/1.0 200 OK\r\nContent-Length: %d\r\n\r\n" % len(b) + b)
    except OSError:
        pass
    c.close()
EOF
fwd6() { sysctl -n net.inet6.ip6.forwarding; }
rules() { pfctl -a $A -sr 2>/dev/null; }
get() { route -T51 exec curl -s -m 3 http://10.97.2.2/ 2>/dev/null; }
apply() { $J "$T" system apply -c $D/titer.conf; }
seen() { grep -c "^$1\$" $D/srv.log 2>/dev/null; }
# wait_for COND SECONDS: COND (a command) true within the bound
wait_for() { i=0; until eval "$1" || [ $i -ge $(($2 * 10)) ]; do i=$((i+1)); sleep 0.1; done; eval "$1"; }
wait_for 'route -T51 exec nc -z -w 1 10.97.2.2 80 2>/dev/null' 10 || { echo "test_system_apply.sh: the server does not answer"; exit 2; }

cat > $D/titer.conf <<C
listen 10.97.1.1:299 transparent name=lan
firewall yes
firewall_interfaces pair51
firewall_ports 80 443
forwarding yes
default allow
user $U
pid_file $D/run/titer.pid
access_log $D/run/access.log
error_log stderr
C
sed 's/^listen 10.97.1.1:299/listen 0.0.0.0:299/' $D/titer.conf > $D/any.conf
out=$("$T" -t -c $D/any.conf 2>&1)
ck "a transparent listener on any address is refused with firewall yes (divert-to reaches the bound address only)" \
	"$(printf '%s' "$out" | grep -q "on any address: pf's divert-to" && echo 1)"
out=$("$T" system show -c $D/titer.conf 2>&1)
ck "show prints the anchor's rules as pfctl input (divert-to the listener's address)" \
	"$(printf '%s' "$out" | grep -q "^pfctl -a $A -f -" && printf '%s' "$out" | grep -q "on { pair51 } inet proto tcp from any to ! <titer_local> port { 80, 443 } ! tagged titer_self scrub (max-mss 65535) divert-to 10.97.1.1 port 299" && echo 1)"

out=$(apply 2>&1); rc=$?
ck "no anchor \"$A\" in pf's rules: the apply refuses with the line to add" "$([ $rc != 0 ] && printf '%s' "$out" | grep -q "^    anchor \"$A\"\$" && echo 1)"
ck "a refused apply leaves the forwarding and the anchor as they were" "$([ "$(fwd6)" = 0 ] && [ -z "$(rules)" ] && echo 1)"

pfctl -q -f $D/pf.main1 || { echo "test_system_apply.sh: the main ruleset with anchor $A not loaded"; exit 2; }
route -T51 exec sh -c 'sleep 60 | nc 10.97.2.2 443' >/dev/null 2>&1 & HOLD=$!
wait_for 'pfctl -ss | grep -q "10.97.2.2:443 <- 10.97.1.2"' 5
ck "a connection to a redirected port forwarded before the apply" "$(pfctl -ss | grep -q '10.97.2.2:443 <- 10.97.1.2' && echo 1)"
out=$(apply 2>&1); rc=$?
echo "$out" | sed 's/^/     /'
ck "the apply loads the anchor (divert-to titer's listener on pair51, not for a packet to an address of the machine)" \
	"$([ $rc = 0 ] && rules | grep -q "pass in quick on pair51 inet proto tcp from any to ! <titer_local> port = 80 flags S/SA scrub (max-mss 65535) ! tagged titer_self divert-to 10.97.1.1 port 299" && rules | grep -q "^match in on pair51 from any to (pair51) tag titer_self" && ! rules | grep -q "(self)" && echo 1)"
ck "the apply sets net.inet6.ip6.forwarding (forwarding yes)" "$([ "$(fwd6)" = 1 ] && echo 1)"
ck "the connection from before the apply is ended (its state)" \
	"$(printf '%s' "$out" | grep -q "[1-9][0-9]* forwarded connection(s) of the redirected ports ended" && ! pfctl -ss | grep -q '10.97.2.2:443 <- 10.97.1.2' && echo 1)"
ck "the journal names the pf anchor and net.inet6.ip6.forwarding (net.inet.ip.forwarding was on: no change)" \
	"$(grep -q '"pf-anchor"' $D/changes.json && grep -q "\"$A\"" $D/changes.json && grep -q '"net.inet6.ip6.forwarding", "before": "0", "value": "1"' $D/changes.json && ! grep -q '"net.inet.ip.forwarding"' $D/changes.json && echo 1)"
bid=$(cat /var/run/titer-system.boot 2>/dev/null)
ck "the journal's boot is the id of /var/run/titer-system.boot (root's, emptied at every boot)" \
	"$([ ${#bid} = 32 ] && grep -q "\"$bid\"" $D/changes.json && [ "$(stat -f %Su:%Lp /var/run/titer-system.boot)" = root:644 ] && echo 1)"
cat $D/changes.json | sed 's/^/     /'
st=$($J "$T" system status 2>&1)
printf '%s\n' "$st" | sed 's/^/     /'
ck "titer system status lists the anchor, read from pf as loaded, and the sysctl" "$(printf '%s' "$st" | grep -q "pf anchor $A: loaded, [1-9][0-9]* rule(s) " && printf '%s' "$st" | grep -q "net.inet6.ip6.forwarding" && echo 1)"

$J "$T" -c $D/titer.conf 2>$D/run/error.log &
wait_for "[ -s $D/run/titer.pid ] && fstat -p \$(cat $D/run/titer.pid) 2>/dev/null | grep -qE ':299( |\$)'" 5
got=$(get)
ck "the client's request reaches the server through titer ($got)" "$([ "$got" = "hello-from-s 10.97.2.1" ] && echo 1)"
wait_for "grep -q ' 10.97.2.2:80 ' $D/run/access.log" 3
ck "the access log names the destination the client asked for" "$(grep -q ' 10.97.1.2:[0-9]* 10.97.2.2:80 .* ok ' $D/run/access.log && echo 1)"
r=$(route -T53 exec curl -s -m 3 http://10.97.2.2/ 2>/dev/null)
ck "a client on an interface outside firewall_interfaces is not taken ($r)" "$([ "$r" = "hello-from-s 10.97.3.2" ] && echo 1)"

# an address the router gets after the apply (an alias, as a new DHCP lease or SLAAC address would be): a LAN
# connection to it is the router's own, never diverted to titer and relayed from the router's address
ifconfig pair51 inet 10.97.1.50/32 alias
python3 $D/own.py 10.97.1.50 >/dev/null 2>&1 & OWN=$!
wait_for 'nc -z -w 1 10.97.1.50 80 2>/dev/null' 5
got=$(route -T51 exec curl -s -m 3 http://10.97.1.50/ 2>/dev/null)
ck "an address added after the apply is not diverted: its own server sees the client ($got)" "$([ "$got" = "own 10.97.1.2" ] && echo 1)"
kill $OWN 2>/dev/null; ifconfig pair51 inet 10.97.1.50 delete; pfctl -q -k 0.0.0.0/0 -k 10.97.1.50

# a state of another rdomain whose networks are the LAN's (10.97.1.0/24 in rdomains 57 and 58): not ended
pairif pair57 57 10.97.1.2/24 && pairif pair58 58 10.97.1.3/24 && ifconfig pair58 patch pair57 && ifconfig lo57 inet 127.0.0.1/8 up &&
	ifconfig lo58 inet 127.0.0.1/8 up || { echo "test_system_apply.sh: rdomains 57 and 58 not set up"; exit 2; }
route -T58 exec python3 $D/own.py 10.97.1.3 >/dev/null 2>&1 & OWN=$!
wait_for 'route -T57 exec nc -z -w 1 10.97.1.3 80 2>/dev/null' 5
route -T57 exec sh -c 'sleep 60 | nc 10.97.1.3 80' >/dev/null 2>&1 & HOLD57=$!
# a connection diverted to titer, held open: titer's own
route -T51 exec sh -c 'sleep 60 | nc 10.97.2.2 443' >/dev/null 2>&1 & HOLD=$!
wait_for 'pfctl -ss | grep "(58) 10.97.1.3:80 <- (58) 10.97.1.2" | grep -q ESTABLISHED && pfctl -ss | grep "10.97.2.2:443 <- 10.97.1.2" | grep -q ESTABLISHED' 5
# the main ruleset loaded again with a rule before the anchor's line (its number changes)
{ echo "match in on pair55 proto tcp to port 7"; cat $D/pf.main1; } > $D/pf.main2
pfctl -q -f $D/pf.main2
out=$(apply 2>&1)
echo "$out" | sed 's/^/     /'
ck "an apply after pf.conf was loaded again keeps the connection titer holds" "$(pfctl -ss | grep '10.97.2.2:443 <- 10.97.1.2' | grep -q ESTABLISHED && echo 1)"
ck "an apply keeps a connection of another rdomain with the LAN's networks" "$(pfctl -ss | grep '(58) 10.97.1.3:80 <- (58) 10.97.1.2' | grep -q ESTABLISHED && echo 1)"
ck "nothing was ended by that apply" "$(printf '%s' "$out" | grep -q 'ended' || echo 1)"
kill $HOLD $HOLD57 $OWN 2>/dev/null; HOLD=

# an address added to another rdomain after the apply is a destination like any other for the LAN: taken by titer
ifconfig lo57 inet 10.97.9.9/32 alias
route -T51 exec curl -s -m 3 http://10.97.9.9/ >/dev/null 2>&1
wait_for "grep -q ' 10.97.9.9:80 ' $D/run/access.log" 3
ck "an address added to another rdomain after the apply is taken by titer, never passed by" "$(grep -q ' 10.97.1.2:[0-9]* 10.97.9.9:80 ' $D/run/access.log && echo 1)"
# an interface of titer's rdomain made after the apply: its address reaches titer, which refuses it (never relayed)
pairif pair59 0 10.97.8.1/24 || { echo "test_system_apply.sh: pair59 not set up"; exit 2; }
python3 $D/own.py 10.97.8.1 > $D/own59.log 2>&1 & OWN=$!
wait_for 'nc -z -w 1 10.97.8.1 80 2>/dev/null' 5
got=$(route -T51 exec curl -s -m 3 http://10.97.8.1/ 2>/dev/null)
wait_for "grep -q 'refusing a connection to 10.97.8.1:80: an address of this machine' $D/run/error.log" 3
ck "an interface made after the apply: titer refuses its address, the router's server is not reached ($got)" \
	"$([ "${got#own}" = "$got" ] && grep -q 'refusing a connection to 10.97.8.1:80: an address of this machine' $D/run/error.log && echo 1)"
kill $OWN 2>/dev/null; OWN=; ifconfig pair59 destroy
pfctl -q -f $D/pf.main1
route -T51 exec nc -z -w 3 10.97.2.2 22 >/dev/null 2>&1
wait_for '[ "$(seen "tcp 22 10.97.1.2")" -ge 1 ]' 3
ck "firewall_forward allow: TCP to a port titer does not take is forwarded with the client's address" "$([ "$(seen 'tcp 22 10.97.1.2')" -ge 1 ] && echo 1)"
route -T51 exec python3 $D/send.py udp 9999
wait_for '[ "$(seen "udp 9999 10.97.1.2")" -ge 1 ]' 3
ck "firewall_forward allow: UDP is forwarded" "$([ "$(seen 'udp 9999 10.97.1.2')" -ge 1 ] && echo 1)"

before=$(rules); apply >/dev/null 2>&1
ck "a second apply of the same plan leaves the anchor as it is" "$([ "$(rules)" = "$before" ] && [ "$(fwd6)" = 1 ] && echo 1)"

kill -9 $(cat $D/run/titer.pid); rm -f $D/run/titer.pid
got=$(get)
ck "titer killed: the anchor stays and the client is refused, never forwarded past titer" "$([ -z "$got" ] && [ -n "$(rules)" ] && echo 1)"

pfctl -q -a $A -F rules
st=$($J "$T" system status 2>&1)
ck "the anchor emptied by hand: titer system status says it is not loaded" "$(printf '%s' "$st" | grep -q "pf anchor $A: not loaded (no rule in pf)" && echo 1)"
apply >/dev/null 2>&1
$J "$T" system undo --stop -c $D/titer.conf; rc=$?
ck "the service's stop (undo --stop) empties the anchor and keeps the forwarding" "$([ $rc = 0 ] && [ -z "$(rules)" ] && [ "$(fwd6)" = 1 ] && echo 1)"
got=$(get)
ck "after the undo the client goes to the server directly ($got)" "$([ "$got" = "hello-from-s 10.97.1.2" ] && echo 1)"

# firewall_forward deny: TCP and UDP the LAN would forward past titer refused and counted, firewall_bypass passes
cat >> $D/titer.conf <<C
firewall_forward deny
firewall_bypass tcp/8080
admin 127.0.0.1:9681
admin_users none
C
out=$(apply 2>&1); rc=$?
echo "$out" | sed 's/^/     /'
ck "firewall_forward deny loads, logged to pflog0" "$([ $rc = 0 ] && rules | grep -q "block return in log quick on pair51 proto tcp from any to ! <titer_stay>" && echo 1)"
$J "$T" -c $D/titer.conf 2>$D/run/error2.log &
wait_for "[ -s $D/run/titer.pid ] && fstat -p \$(cat $D/run/titer.pid) 2>/dev/null | grep -q ':9681'" 5
ck "a forwarded connection to another port is refused" "$(route -T51 exec nc -z -w 3 10.97.2.2 22 2>/dev/null || echo 1)"
ck "firewall_bypass tcp/8080 passes" "$(route -T51 exec nc -z -w 3 10.97.2.2 8080 2>/dev/null && echo 1)"
u0=$(seen 'udp 9999 10.97.1.2'); g0=$(seen 'proto 47 10.97.1.2')
route -T51 exec python3 $D/send.py udp 9999; route -T51 exec python3 $D/send.py proto 47; route -T51 exec python3 $D/send.py proto 253
wait_for '[ "$(seen "proto 253 10.97.1.2")" -ge 1 ] && [ "$(seen "proto 47 10.97.1.2")" -gt '$g0' ]' 3
ck "deny: UDP is refused" "$([ "$(seen 'udp 9999 10.97.1.2')" = "$u0" ] && echo 1)"
ck "deny without strict: another IP protocol (47) is forwarded" "$([ "$(seen 'proto 47 10.97.1.2')" -gt "$g0" ] && echo 1)"
wait_for "curl -s -m 3 http://127.0.0.1:9681/stats | grep -q '\"proto\":\"tcp\",\"port\":22'" 5
st=$(curl -s -m 3 http://127.0.0.1:9681/stats)
ck "titer counts the drops from pflog0 (forward_drops: bound, counting, tcp/22)" \
	"$(printf '%s' "$st" | grep -q '"forward_drops":{"bound":true,"reason":"counting"' && printf '%s' "$st" | grep -q '"proto":"tcp","port":22' && echo 1)"
ck "the refusal's access log line: firewall 10.97.1.2 10.97.2.2:22 - tcp rule=0 forward-denied" \
	"$(grep -q ' firewall 10.97.1.2 10.97.2.2:22 - tcp rule=0 forward-denied' $D/run/access.log && echo 1)"

# deny strict: every other protocol but ICMP and those firewall_bypass names refused as well
sed -i 's/^firewall_forward deny$/firewall_forward deny strict/; s/^firewall_bypass tcp\/8080$/firewall_bypass tcp\/8080 proto\/253/' $D/titer.conf
apply >/dev/null 2>&1
g0=$(seen 'proto 47 10.97.1.2'); b0=$(seen 'proto 253 10.97.1.2')
route -T51 exec python3 $D/send.py proto 47; route -T51 exec python3 $D/send.py proto 253
wait_for '[ "$(seen "proto 253 10.97.1.2")" -gt '$b0' ]' 3
ck "deny strict: firewall_bypass proto/253 passes" "$([ "$(seen 'proto 253 10.97.1.2')" -gt "$b0" ] && echo 1)"
ck "deny strict: IP protocol 47 is refused" "$([ "$(seen 'proto 47 10.97.1.2')" = "$g0" ] && echo 1)"

kill $(cat $D/run/titer.pid) 2>/dev/null
wait_for "! kill -0 \$(cat $D/run/titer.pid 2>/dev/null) 2>/dev/null" 5
$J "$T" system undo -c $D/titer.conf
ck "undo takes everything back: the anchor empty, net.inet6.ip6.forwarding as before titer" "$([ -z "$(rules)" ] && [ "$(fwd6)" = 0 ] && [ "$(sysctl -n net.inet.ip.forwarding)" = 1 ] && echo 1)"
ck "the journal is empty after the undo" "$([ -z "$($J "$T" system status 2>/dev/null | grep -E 'pf-anchor|sysctl')" ] && echo 1)"
# the journal's lock is a regular file of root's with one link: another name of it, put where only
# root may write, is refused before anything is changed; the journal's directory is made with mode 0711 whatever the
# umask: the unit's umask would leave 0710, which titer's user cannot enter
JD=$D/jd
jj() { env TITER_JOURNAL=$JD/changes.json "$T" system "$@"; }
mkdir -p $JD; chmod 755 $JD; : > $D/lock2; ln $D/lock2 $JD/changes.json.lock
out=$(jj apply -c $D/titer.conf 2>&1); rc=$?
ck "a lock with two names: apply refused, nothing applied, no journal" "$([ $rc != 0 ] && printf '%s' "$out" | grep -q "changes.json.lock: not a regular file of root's with one link" && [ -z "$(rules)" ] && [ ! -e $JD/changes.json ] && echo 1)"
out=$(jj undo 2>&1); rc=$?
ck "... undo refused too" "$([ $rc != 0 ] && printf '%s' "$out" | grep -q "not a regular file of root's with one link" && echo 1)"
rm -f $JD/changes.json.lock $D/lock2
jj apply -c $D/titer.conf >/dev/null 2>&1; rc=$?
ck "the lock made again, one link (root's, a regular file): apply goes on, the anchor loaded" "$([ $rc = 0 ] && [ -n "$(rules)" ] && [ "$(stat -f '%u %l' $JD/changes.json.lock)" = '0 1' ] && echo 1)"
jj undo --stop -c $D/titer.conf >/dev/null 2>&1; rm -rf $JD
ck "... taken back (the anchor empty)" "$([ -z "$(rules)" ] && echo 1)"
(umask 027; jj apply -c $D/titer.conf >/dev/null 2>&1)
ck "umask 027, first apply: the journal's directory made 0 711, the journal 0644" "$([ "$(stat -f '%u %Lp' $JD)" = '0 711' ] && [ "$(stat -f '%Lp' $JD/changes.json)" = 644 ] && echo 1)"
jj undo --stop -c $D/titer.conf >/dev/null 2>&1; rm -rf $JD
(umask 027; jj undo >/dev/null 2>&1)
ck "umask 027, undo before any apply (the lock makes the directory): 0 711" "$([ "$(stat -f '%u %Lp' $JD)" = '0 711' ] && echo 1)"
(umask 027; jj apply -c $D/titer.conf >/dev/null 2>&1)
ck "... and 0 711 after the apply that follows" "$([ "$(stat -f '%u %Lp' $JD)" = '0 711' ] && [ -n "$(rules)" ] && echo 1)"
jj undo --stop -c $D/titer.conf >/dev/null 2>&1; rm -rf $JD
ck "... taken back, the anchor empty" "$([ -z "$(rules)" ] && echo 1)"
mkdir -p $D/run/sys; chown $U $D/run/sys
out=$(env TITER_JOURNAL=$D/run/sys/changes.json "$T" system status 2>&1)
ck "a journal directory that titer's user may write is refused" "$(printf '%s' "$out" | grep -q "not a directory of root's" && echo 1)"
echo "$n checks, $fail failed"
[ $fail = 0 ] || { tail -20 $D/run/error.log $D/run/error2.log 2>/dev/null; printf '%s\n' "${st:-}" | cut -c 1-600; exit 1; }
