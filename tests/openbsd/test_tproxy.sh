#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
# OpenBSD, as root: listen ... transparent and listen ... tproxy keep_client_ip over IPv4 and IPv6, with the pf anchor
# loaded by titer system apply (divert-to for each family; divert-reply for the connections titer makes from the
# client's address), on a test network of pair(4) interfaces.
# usage: sh tests/openbsd/test_tproxy.sh [TITER]   (TITER: a test build, make PF_ANCHOR_TEST=titer-test)
#
# The build must load the anchor titer-test (titer -V names it): the anchor titer of a router in service is its live
# LAN firewall, never loaded, flushed or replaced here; its rules are compared before and after. The main ruleset is
# made to call titer-test while the test runs (/etc/pf.conf without its "load anchor" lines, with anchor "titer-test"
# added; the file is not changed) and loaded again without that line at the end. A timer puts the main ruleset and
# net.inet6.ip6.forwarding back should the test be killed.
#
# Network: router (titer, rdomain 0) pair61 10.96.1.1/24 fd96:1::1/64 (firewall_interfaces), pair63 10.96.2.1/24
# fd96:2::1/64; client rdomain 61 (10.96.1.2, fd96:1::2), server rdomain 62 (10.96.2.2, fd96:2::2: TCP 80, the answer
# names the peer's address). net.inet6.ip6.forwarding is 0 before the test (forwarding yes sets it, the undo takes it
# back). Needs python3 and curl.
set -u
T=${1:-./titer}; case $T in /*) ;; *) T=$PWD/$T;; esac
A=titer-test
D=/var/run/titer-tproxy
[ "$(id -u)" = 0 ] || { echo "test_tproxy.sh: needs root"; exit 2; }
"$T" -V | grep -q "^pf anchor: $A " || { echo "test_tproxy.sh: $T is not a test build of the anchor $A (make PF_ANCHOR_TEST=$A)"; exit 2; }
[ "$(sysctl -n net.inet6.ip6.forwarding)" = 0 ] || { echo "test_tproxy.sh: net.inet6.ip6.forwarding is not 0"; exit 2; }
live() { pfctl -a titer -sr 2>/dev/null | sha256; }
LIVE0=$(live)
rm -rf $D; mkdir -p $D/run; chmod 755 $D
grep -v '^[[:space:]]*load[[:space:]]' /etc/pf.conf > $D/pf.main0
{ cat $D/pf.main0; echo "anchor \"$A\""; } > $D/pf.main1
J="env TITER_JOURNAL=$D/changes.json"
fail=0 n=0
ck() { n=$((n+1)); if [ "$2" = 1 ]; then echo "ok   $1"; else echo "FAIL $1"; fail=$((fail+1)); fi; }
R=$D/run
stop_titer() {
	[ -s $R/titer.pid ] || return 0
	p=$(cat $R/titer.pid); kill $p 2>/dev/null
	wait_for "! kill -0 $p 2>/dev/null" 5; rm -f $R/titer.pid
}
cleanup() {
	for R in $D/run $D/run0; do stop_titer; done
	[ -n "${SRV:-}" ] && kill $SRV 2>/dev/null
	[ -n "${TIMER:-}" ] && { pkill -P $TIMER sleep; kill $TIMER; } 2>/dev/null; rm -f /var/run/titer-tproxy.pf
	[ -f $D/changes.json ] && $J "$T" system undo -c $D/titer.conf >/dev/null 2>&1
	sysctl -q net.inet6.ip6.forwarding=0 >/dev/null
	pfctl -q -f $D/pf.main0 2>/dev/null
	for v in 0 61 62; do pfctl -q -V $v -k 10.96.0.0/16 2>/dev/null; pfctl -q -V $v -k fd96::/16 2>/dev/null; done
	pfctl -q -a $A -F rules 2>/dev/null; pfctl -q -a $A -F Tables 2>/dev/null
	for i in pair62 pair64 pair61 pair63 lo61 lo62; do ifconfig $i destroy 2>/dev/null; done
	if [ "$(live)" = "$LIVE0" ]; then echo "ok   the live anchor titer is unchanged"; else echo "FAIL the live anchor titer changed"; fi
	rm -rf $D
}
trap cleanup EXIT
trap 'exit 1' INT TERM
cp $D/pf.main0 /var/run/titer-tproxy.pf
( sleep 600 && pfctl -q -f /var/run/titer-tproxy.pf && pfctl -q -a $A -F rules; sysctl -q net.inet6.ip6.forwarding=0
  rm -f /var/run/titer-tproxy.pf ) </dev/null >/dev/null 2>&1 &
TIMER=$!
# wait_for COND SECONDS: COND (a command) true within the bound
wait_for() { i=0; until eval "$1" || [ $i -ge $(($2 * 10)) ]; do i=$((i+1)); sleep 0.1; done; eval "$1"; }

pairif() { ifconfig $1 create && ifconfig $1 rdomain $2 && ifconfig $1 inet $3 up && ifconfig $1 inet6 $4; }
pairif pair61 0 10.96.1.1/24 fd96:1::1/64 && pairif pair62 61 10.96.1.2/24 fd96:1::2/64 && ifconfig pair62 patch pair61 &&
pairif pair63 0 10.96.2.1/24 fd96:2::1/64 && pairif pair64 62 10.96.2.2/24 fd96:2::2/64 && ifconfig pair64 patch pair63 &&
ifconfig lo61 inet 127.0.0.1/8 up && ifconfig lo62 inet 127.0.0.1/8 up &&
route -qT61 add default 10.96.1.1 && route -qT62 add default 10.96.2.1 &&
route -qT61 add -inet6 default fd96:1::1 && route -qT62 add -inet6 default fd96:2::1 ||
	{ echo "test_tproxy.sh: network setup failed"; exit 2; }
wait_for '! ifconfig pair61 | grep -q tentative && ! ifconfig pair62 | grep -q tentative && ! ifconfig pair63 | grep -q tentative && ! ifconfig pair64 | grep -q tentative' 5 ||
	{ echo "test_tproxy.sh: the IPv6 addresses stay tentative"; exit 2; }

cat > $D/srv.py <<'EOF'
import socket, threading
def tcp(fam, addr):
    s = socket.socket(fam); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((addr, 80)); s.listen(16)
    while True:
        c, a = s.accept()
        try:
            c.settimeout(3); c.recv(4096)
            b = ("hello-from-s %s\n" % a[0]).encode()
            c.sendall(b"HTTP/1.0 200 OK\r\nContent-Length: %d\r\n\r\n" % len(b) + b)
        except OSError:
            pass
        c.close()
threading.Thread(target=tcp, args=(socket.AF_INET, "10.96.2.2"), daemon=True).start()
threading.Thread(target=tcp, args=(socket.AF_INET6, "fd96:2::2"), daemon=True).start()
threading.Event().wait()
EOF
route -T62 exec python3 $D/srv.py >/dev/null 2>&1 & SRV=$!
rules() { pfctl -a $A -sr 2>/dev/null; }
get4() { route -T61 exec curl -s -m 3 http://10.96.2.2/ 2>/dev/null; }
get6() { route -T61 exec curl -s -m 3 'http://[fd96:2::2]/' 2>/dev/null; }
apply() { $J "$T" system apply -c $D/titer.conf; }
start() {
	$J "$T" -c $D/titer.conf 2>>$D/error.log &
	wait_for "[ -s $R/titer.pid ] && fstat -p \$(cat $R/titer.pid) 2>/dev/null | grep -qE ':$1( |\$)'" 5
}
wait_for 'route -T61 exec nc -z -w 1 10.96.2.2 80 2>/dev/null' 10 ||
	{ echo "test_tproxy.sh: the server does not answer"; exit 2; }
pfctl -q -f $D/pf.main1 || { echo "test_tproxy.sh: the main ruleset with anchor $A not loaded"; exit 2; }

# 1. transparent, one listener per family: the server sees the router's address of its link
cat > $D/titer.conf <<C
listen 10.96.1.1:299 transparent name=t4
listen [fd96:1::1]:299 transparent name=t6
firewall yes
firewall_interfaces pair61
firewall_ports 80
forwarding yes
default allow
user _titer
pid_file $D/run/titer.pid
access_log $D/run/access.log
error_log stderr
C
chown _titer $D/run
out=$(apply 2>&1); rc=$?
echo "$out" | sed 's/^/     /'
ck "transparent: the anchor holds a divert-to rule per family" \
	"$([ $rc = 0 ] && rules | grep -q 'pass in quick on pair61 inet proto tcp .* port = 80 .*divert-to 10.96.1.1 port 299' && rules | grep -q 'pass in quick on pair61 inet6 proto tcp .* port = 80 .*divert-to fd96:1::1 port 299' && echo 1)"
ck "transparent: its packets carry no firewall_mark tag (as on Linux, where only tproxy and quic mark)" \
	"$([ $rc = 0 ] && ! rules | grep -q titer_mark_ && echo 1)"
start 299
got=$(get4)
ck "transparent IPv4: the request reaches the server through titer ($got)" "$([ "$got" = "hello-from-s 10.96.2.1" ] && echo 1)"
got=$(get6)
ck "transparent IPv6: the request reaches the server through titer ($got)" "$([ "$got" = "hello-from-s fd96:2::1" ] && echo 1)"
wait_for "grep -q ' \\[fd96:2::2\\]:80 ' $D/run/access.log" 3
ck "transparent IPv6: the access log names the client and the destination it asked for" \
	"$(grep -q ' \[fd96:1::2\]:[0-9]* \[fd96:2::2\]:80 .* ok ' $D/run/access.log && echo 1)"
stop_titer
grep -v '^user ' $D/titer.conf > $D/root.conf
# titer as root: its own pid file and access log, in a directory of root's
mkdir -p $D/run0
sed "s/ transparent / tproxy keep_client_ip /; s|$D/run/|$D/run0/|" $D/root.conf > $D/kci.conf
{ cat $D/kci.conf; echo "user _titer"; } > $D/kciuser.conf
out=$("$T" -t -c $D/kciuser.conf 2>&1)
printf '%s\n' "$out" | sed 's/^/     /'
ck "keep_client_ip together with user is refused (SO_BINDANY needs root)" "$(printf '%s' "$out" | grep -q 'keep_client_ip binds to the client' && echo 1)"

# 2. tproxy keep_client_ip, titer as root: the server sees the client's own address, the replies come back through
# divert-reply
cp $D/kci.conf $D/titer.conf
R=$D/run0
out=$(apply 2>&1); rc=$?
echo "$out" | sed 's/^/     /'
ck "tproxy keep_client_ip: divert-to per family and divert-reply for root's connections per family" \
	"$([ $rc = 0 ] && rules | grep -q 'inet proto tcp .* port = 80 .*divert-to 10.96.1.1 port 299' && rules | grep -q 'inet6 proto tcp .* port = 80 .*divert-to fd96:1::1 port 299' && rules | grep -q 'pass out quick inet proto tcp from ! <titer_local> to any user = 0 .*divert-reply' && rules | grep -q 'pass out quick inet6 proto tcp from ! <titer_local> to any user = 0 .*divert-reply' && echo 1)"
ck "tproxy: firewall_mark as the pf tag titer_mark_0x7469 on the divert-to rule of each family, no rtable" \
	"$(rules | grep -q 'inet proto tcp .* tag titer_mark_0x7469 .*divert-to 10.96.1.1 port 299' && rules | grep -q 'inet6 proto tcp .* tag titer_mark_0x7469 .*divert-to fd96:1::1 port 299' && ! rules | grep -q ' rtable ' && echo 1)"
start 299
got=$(get4)
ck "tproxy keep_client_ip IPv4: the server sees the client's address ($got)" "$([ "$got" = "hello-from-s 10.96.1.2" ] && echo 1)"
got=$(get6)
ck "tproxy keep_client_ip IPv6: the server sees the client's address ($got)" "$([ "$got" = "hello-from-s fd96:1::2" ] && echo 1)"
wait_for "[ \$(grep -c ' ok ' $R/access.log) -ge 2 ]" 3
ck "tproxy: the access log names both destinations" \
	"$(grep -q ' 10.96.1.2:[0-9]* 10.96.2.2:80 .* ok ' $R/access.log && grep -q ' \[fd96:1::2\]:[0-9]* \[fd96:2::2\]:80 .* ok ' $R/access.log && echo 1)"
stop_titer

# 3. tproxy without keep_client_ip as root: no divert-reply rule, the server sees the router; firewall_mark 0x7 names
# the tag (firewall_table is read and not used on OpenBSD)
{ sed 's/ keep_client_ip//' $D/kci.conf; echo "firewall_mark 0x7"; echo "firewall_table 107"; } > $D/titer.conf
out=$(apply 2>&1); rc=$?
ck "tproxy without keep_client_ip: no divert-reply rule" "$([ $rc = 0 ] && ! rules | grep -q divert-reply && echo 1)"
ck "firewall_mark 0x7: the tag titer_mark_0x7, no rtable" \
	"$(rules | grep -q 'inet6 proto tcp .* tag titer_mark_0x7 .*divert-to fd96:1::1 port 299' && ! rules | grep -qE 'titer_mark_0x7469| rtable ' && echo 1)"
start 299
got=$(get6)
ck "tproxy IPv6 without keep_client_ip: the server sees the router ($got)" "$([ "$got" = "hello-from-s fd96:2::1" ] && echo 1)"
stop_titer
$J "$T" system undo -c $D/titer.conf >/dev/null 2>&1
ck "undo: the anchor empty, net.inet6.ip6.forwarding 0 again" "$([ -z "$(rules)" ] && [ "$(sysctl -n net.inet6.ip6.forwarding)" = 0 ] && echo 1)"
[ $fail = 0 ] || { echo "     error log:"; sed 's/^/     /' $D/error.log; }
echo "$n checks, $fail failed"
[ $fail = 0 ]
