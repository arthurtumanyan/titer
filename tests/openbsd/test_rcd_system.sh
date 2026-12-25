#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
# OpenBSD, as root: the system changes of a titer service with firewall yes, made and taken back through the rc.d
# script (packaging/openbsd/titer.rc linked as /etc/rc.d/titer_fwtest), titerctl and the package's removal line
# (the @unexec-delete of packaging/openbsd/port/pkg/PLIST). usage: doas sh tests/openbsd/test_rcd_system.sh [TREE]
# TREE: the built tree whose titer is a test build of the pf anchor titer-test (gmake PF_ANCHOR_TEST=titer-test);
# the script, titer and a titer-supervise built for them are installed in $D with their paths, and the journal is
# $D/changes.json (TITER_JOURNAL, set by the script's copy), so that the machine's journal is never touched. pf: as
# tests/openbsd/test_system_apply.sh, the main ruleset calls titer-test while the test runs and the live anchor titer
# is compared before and after. The LAN: pair61 10.97.5.1/24, a client in rdomain 61 (10.97.5.2) and a server in
# rdomain 62 (10.97.6.2:80) behind pair63. net.inet6.ip6.forwarding must be 0 (forwarding yes sets it).
# Checked: titer.conf is _titer's, as packaged: rcctl start refuses until root accepts the plan with the command it
# names, then applies (the anchor holds the divert-to, forwarding on) and the client is served through titer;
# titerctl changes [--json] and titer system status list the anchor and the sysctl; rcctl reload applies a changed
# plan only once it is accepted; kill -9 of titer leaves the anchor; rcctl restart keeps it; rcctl stop empties
# the anchor and keeps the forwarding; titerctl undo takes everything back; the removal line takes everything back.
set -u
T=$(cd "${1:-.}" && pwd)
A=titer-test
D=/var/titer-fwtest
U=_titer
pass=0 fail=0
chk() { d=$1; shift; if "$@"; then pass=$((pass+1)); echo "ok   $d"; else fail=$((fail+1)); echo "FAIL $d"; fi; }
within() { n=$1; shift; while [ "$n" -gt 0 ]; do "$@" && return 0; sleep 0.1; n=$((n-1)); done; "$@"; }
[ "$(id -u)" = 0 ] || { echo "test_rcd_system.sh: run as root"; exit 2; }
"$T/titer" -V | grep -q "^pf anchor: $A " || { echo "test_rcd_system.sh: $T/titer is not a test build of the anchor $A"; exit 2; }
[ "$(sysctl -n net.inet6.ip6.forwarding)" = 0 ] || { echo "test_rcd_system.sh: net.inet6.ip6.forwarding is not 0"; exit 2; }
live() { pfctl -a titer -sr 2>/dev/null | sha256; }
LIVE0=$(live)
J="env TITER_JOURNAL=$D/changes.json"
cleanup() {
	rcctl stop titer_fwtest >/dev/null 2>&1
	[ -f $D/changes.json ] && $J $D/titer system undo >/dev/null 2>&1
	[ -n "${SRV:-}" ] && kill $SRV 2>/dev/null
	[ -n "${TIMER:-}" ] && { pkill -P $TIMER sleep; kill $TIMER; } 2>/dev/null
	sysctl -q net.inet6.ip6.forwarding=0 >/dev/null
	[ -f /var/run/titer-fwtest.pf ] && pfctl -q -f /var/run/titer-fwtest.pf
	for v in 0 61 62; do pfctl -q -V $v -k 10.97.0.0/16 2>/dev/null; pfctl -q -V $v -k 0.0.0.0/0 -k 10.97.0.0/16 2>/dev/null; done
	pfctl -q -a $A -F rules 2>/dev/null; pfctl -q -a $A -F Tables 2>/dev/null
	for i in pair62 pair64 pair61 pair63 lo61 lo62; do ifconfig $i destroy 2>/dev/null; done
	rm -f /etc/rc.d/titer_fwtest /var/run/titer-fwtest.pf; rm -rf $D $D-system
	if [ "$(live)" = "$LIVE0" ]; then echo "ok   the live anchor titer is unchanged"; else echo "FAIL the live anchor titer changed"; fi
}
trap cleanup EXIT
trap 'exit 1' INT TERM
rm -rf $D $D-system; mkdir -p $D; chmod 755 $D
grep -v '^[[:space:]]*load[[:space:]]' /etc/pf.conf > /var/run/titer-fwtest.pf
( sleep 900 && pfctl -q -f /var/run/titer-fwtest.pf && pfctl -q -a $A -F rules; sysctl -q net.inet6.ip6.forwarding=0
  rm -f /var/run/titer-fwtest.pf ) </dev/null >/dev/null 2>&1 &
TIMER=$!
{ cat /var/run/titer-fwtest.pf; echo "anchor \"$A\""; } | pfctl -q -f - || { echo "test_rcd_system.sh: pf not hooked"; exit 2; }

pairif() { ifconfig $1 create && ifconfig $1 rdomain $2 && ifconfig $1 inet $3 up; }
pairif pair61 0 10.97.5.1/24 && pairif pair62 61 10.97.5.2/24 && ifconfig pair62 patch pair61 &&
pairif pair63 0 10.97.6.1/24 && pairif pair64 62 10.97.6.2/24 && ifconfig pair64 patch pair63 &&
ifconfig lo61 inet 127.0.0.1/8 up && ifconfig lo62 inet 127.0.0.1/8 up &&
route -qT61 add default 10.97.5.1 && route -qT62 add default 10.97.6.1 || { echo "test_rcd_system.sh: network setup failed"; exit 2; }
cat > $D/srv.py <<'EOF'
import socket
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("10.97.6.2", 80)); s.listen(16)
while True:
    c, a = s.accept()
    try:
        c.settimeout(3); c.recv(4096); b = ("hello %s\n" % a[0]).encode()
        c.sendall(b"HTTP/1.0 200 OK\r\nContent-Length: %d\r\n\r\n" % len(b) + b)
    except OSError:
        pass
    c.close()
EOF
route -T62 exec python3 $D/srv.py >/dev/null 2>&1 & SRV=$!

install -m 755 "$T/titer" $D/titer || exit 2
cc -std=c11 -O2 -DTITER_BIN="\"$D/titer\"" -o $D/titer-supervise "$T/src/supervise/titer-supervise.c" || exit 2
sed -e "s,/usr/local/sbin/,$D/,g" -e "s,/etc/titer/,$D/,g" \
    -e "s,^\. /etc/rc.d/rc.subr\$,export TITER_JOURNAL=$D/changes.json; . /etc/rc.d/rc.subr," \
    "$T/packaging/openbsd/titer.rc" > $D/titer.rc
grep -q "TITER_JOURNAL=$D/changes.json" $D/titer.rc || { echo "test_rcd_system.sh: the script's copy has no journal"; exit 2; }
install -m 555 $D/titer.rc /etc/rc.d/titer_fwtest
mkdir -p $D/run; chown $U:$U $D/run
cat > $D/fwtest.conf <<C
listen 10.97.5.1:299 transparent name=lan
firewall yes
firewall_interfaces pair61
firewall_ports 80
forwarding ipv6
default allow
user $U
pid_file $D/run/titer.pid
admin_socket $D/run/ctl.sock
access_log $D/run/access.log
C
chown $U:$U $D/fwtest.conf; chmod 640 $D/fwtest.conf
fwd6() { sysctl -n net.inet6.ip6.forwarding; }
rules() { pfctl -a $A -sr 2>/dev/null; }
loaded() { rules | grep -q "pass in quick on pair61 inet proto tcp from any to ! <titer_local> port = 80 .*divert-to 10.97.5.1 port 299"; }
tpid() { pgrep -U $U -xf "$D/titer -c $D/fwtest.conf"; }
get() { route -T61 exec curl -s -m 3 http://10.97.6.2/ 2>/dev/null; }
listed() { o=$("$@" 2>&1); echo "$o" | grep -q "pf anchor $A" && echo "$o" | grep -q 'net.inet6.ip6.forwarding'; }

n0=$(grep -c "titer_fwtest.*apply --accept=" /var/log/daemon)
rcctl -f start titer_fwtest >/dev/null 2>&1
acc=$(grep "titer_fwtest.*apply --accept=" /var/log/daemon | tail -1 | grep -o "titer system apply --accept=[0-9a-f]* -c [^ ]*")
chk "start before the plan is accepted: the --accept command in syslog (daemon, tag titer_fwtest)" \
	eval '[ "$(grep -c "titer_fwtest.*apply --accept=" /var/log/daemon)" -gt "$n0" ] && [ -n "$acc" ]'
chk "start before the plan is accepted: titer runs, nothing loaded" eval 'within 50 eval "[ -n \"\$(tpid)\" ]" && [ -z "$(rules)" ] && [ "$(fwd6)" = 0 ]'
rcctl stop titer_fwtest >/dev/null 2>&1
$J $D/titer ${acc#titer } >/dev/null 2>&1
chk "root accepts the plan with the named command: anchor loaded, forwarding on" eval 'loaded && [ "$(fwd6)" = 1 ]'
pfctl -q -a $A -F rules
rcctl -f start titer_fwtest >/dev/null 2>&1
chk "rcctl start applies the accepted plan (the anchor loaded again) and titer runs" eval 'within 50 eval "[ -n \"\$(tpid)\" ]" && loaded'
chk "the client is served through titer (hello 10.97.6.1)" within 30 eval '[ "$(get)" = "hello 10.97.6.1" ]'
chk "titerctl changes lists the anchor and the sysctl" listed $J $D/titer ctl changes
chk "titerctl changes --json lists them" eval '$J $D/titer ctl changes --json | grep -q "\"kind\": \"pf-anchor\""'
chk "titer system status lists them, the anchor loaded" eval 'listed $J $D/titer system status && $J $D/titer system status | grep -q "pf anchor $A: loaded"'

sed -i 's/^firewall_ports 80$/firewall_ports 80 8080/' $D/fwtest.conf
out=$(rcctl reload titer_fwtest 2>&1)
chk "rcctl reload of a changed plan not accepted: refused, the anchor as it was" eval '! rules | grep -q "port = 8080" && [ -n "$(tpid)" ]'
acc=$($J $D/titer system apply -c $D/fwtest.conf 2>&1 | grep -o "titer system apply --accept=[0-9a-f]* -c [^ ]*" | head -1)
$J $D/titer ${acc#titer } >/dev/null 2>&1
rcctl reload titer_fwtest >/dev/null 2>&1
chk "rcctl reload after the accept: the anchor takes port 8080" eval 'rules | grep -q "port = 8080"'

old=$(tpid); kill -9 $old
chk "kill -9 of titer: titer-supervise starts it again, the anchor stays" within 50 eval 'p=$(tpid); [ -n "$p" ] && [ "$p" != "$old" ] && loaded'
rcctl restart titer_fwtest >/dev/null 2>&1
chk "rcctl restart keeps the anchor and the forwarding" eval 'within 50 eval "[ -n \"\$(tpid)\" ]" && loaded && [ "$(fwd6)" = 1 ]'
rcctl stop titer_fwtest >/dev/null 2>&1
chk "rcctl stop empties the anchor and keeps the forwarding (undo --stop)" eval '[ -z "$(tpid)" ] && [ -z "$(rules)" ] && [ "$(fwd6)" = 1 ]'
chk "after the stop the client goes to the server directly" within 30 eval '[ "$(get)" = "hello 10.97.5.2" ]'

rcctl -f start titer_fwtest >/dev/null 2>&1
within 50 eval '[ -n "$(tpid)" ]'
$J $D/titer ctl undo >/dev/null 2>&1
chk "titerctl undo takes everything back: the anchor empty, forwarding as before" eval '[ -z "$(rules)" ] && [ "$(fwd6)" = 0 ]'
rcctl stop titer_fwtest >/dev/null 2>&1
rcctl -f start titer_fwtest >/dev/null 2>&1
within 50 eval '[ -n "$(tpid)" ] && loaded'
rcctl stop titer_fwtest >/dev/null 2>&1
# the package's removal: the @unexec-delete line of the packing list, its %D the prefix of the test's titer
line=$(sed -n 's/^@unexec-delete //p' "$T/packaging/openbsd/port/pkg/PLIST" | grep 'system undo')
cmd=$(printf '%s\n' "$line" | sed -e "s,cd %D \&\& sbin/,cd $D \&\& ./," -e "s,%D/sbin/,$D/,")
chk "the packing list takes the changes back at a removal (@unexec-delete $line)" eval '[ -n "$line" ]'
$J sh -c "$cmd" >/dev/null 2>&1
chk "after the removal line: forwarding as before titer, the journal empty" \
	eval '[ "$(fwd6)" = 0 ] && [ -z "$(rules)" ] && ! $J $D/titer system status | grep -q -e pf-anchor -e "pf anchor" -e sysctl'
echo "$pass passed, $fail failed"
[ $fail = 0 ]
