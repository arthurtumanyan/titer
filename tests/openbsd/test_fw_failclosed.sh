#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
# OpenBSD, as root: the start of a service whose configuration holds another error, with `firewall yes`, fails closed
# (the owner's decision of 24 December 2026 on high firewall listener ports, option a: the apply runs before the
# check). The rc.d script packaging/openbsd/titer.rc (or RC) is installed as /etc/rc.d/titer_fwfc with the test's
# paths (titer, titer-supervise and the configuration in $D, the journal TITER_JOURNAL=$D/changes.json) and started
# directly with -d (rcctl keeps its messages), so that its rc_pre runs in its own order. The LAN: pair91 (rdomain
# 0, firewall_interfaces), a client in rdomain 91 behind it and a server in rdomain 92 (port 80) behind pair93; pf's
# main ruleset calls the anchor titer-test while the test runs (/etc/pf.conf without its "load anchor" lines, as
# tests/openbsd/test_system_apply.sh does) and is loaded again without that line at the end; the live anchor titer
# is compared before and after, and net.inet.ip.forwarding is put back as it was. The configuration, root's, holds
# a transparent listener on port 299 with `firewall yes` and a list whose file does not exist: titer system apply
# --start accepts it, titer -t refuses it.
# Checked, by what the client and the server observe: rc_pre runs the apply before the check, which loads the
# divert-to of ports 80 and 443 to port 299; the start fails at the check, naming the list, and titer does not run
# (nothing listens on 299); a client's connection to port 80 of the server is refused and the server sees none (never
# passed around titer); titer system undo empties the anchor and the same connection reaches the server again.
# usage: doas sh tests/openbsd/test_fw_failclosed.sh [TREE [RC]]   (TREE: a test build, gmake PF_ANCHOR_TEST=titer-test;
# the user _titer must exist: exit 77 without it)
set -u
S=$(cd "${1:-.}" && pwd)
RC=${2:-$S/packaging/openbsd/titer.rc}; case $RC in /*) ;; *) RC=$PWD/$RC;; esac
A=titer-test
D=/var/titer-fwfc
U=_titer
N=titer_fwfc
[ "$(id -u)" = 0 ] || { echo "test_fw_failclosed.sh: run as root"; exit 2; }
id $U >/dev/null 2>&1 || { echo "SKIP: no user $U"; exit 77; }
"$S/titer" -V | grep -q "^pf anchor: $A " || { echo "test_fw_failclosed.sh: $S/titer is not a test build of the anchor $A"; exit 2; }
command -v python3 >/dev/null && command -v curl >/dev/null || { echo "SKIP: python3 and curl are needed"; exit 77; }
live() { pfctl -a titer -sr 2>/dev/null | sha256; }
LIVE0=$(live)
FWD0=$(sysctl -n net.inet.ip.forwarding)
made=                                       # the directories of /var/run that rc_pre makes and the test removes
for d in /var/run/titer /var/run/titer-opener /var/run/titer-upgrade; do [ -e $d ] || made="$made $d"; done
J="env TITER_JOURNAL=$D/changes.json"
pass=0 fail=0
ck() { if [ "$2" = 1 ]; then pass=$((pass + 1)); echo "ok   $1"; else fail=$((fail + 1)); echo "FAIL $1"; [ -n "${3:-}" ] && printf '%s\n' "$3" | sed 's/^/     /' | head -8; fi; }
cleanup() {
	rcctl stop $N >/dev/null 2>&1
	[ -f $D/changes.json ] && $J $D/titer system undo >/dev/null 2>&1
	[ -n "${SRV:-}" ] && kill $SRV 2>/dev/null
	[ -n "${TIMER:-}" ] && { pkill -P $TIMER sleep; kill $TIMER; } 2>/dev/null
	sysctl -q net.inet.ip.forwarding=$FWD0 >/dev/null
	[ -f /var/run/titer-fwfc.pf ] && pfctl -q -f /var/run/titer-fwfc.pf
	for v in 0 91 92; do pfctl -q -V $v -k 10.97.0.0/16 2>/dev/null; pfctl -q -V $v -k 0.0.0.0/0 -k 10.97.0.0/16 2>/dev/null; done
	pfctl -q -a $A -F rules 2>/dev/null; pfctl -q -a $A -F Tables 2>/dev/null
	for i in pair92 pair94 pair91 pair93 lo91 lo92; do ifconfig $i destroy 2>/dev/null; done
	rm -f /etc/rc.d/$N /var/run/titer-fwfc.pf /var/run/$N.user; rm -rf $D $D-system
	for d in $made; do rm -rf $d; done
	if [ "$(live)" = "$LIVE0" ]; then echo "ok   the live anchor titer is unchanged"; else echo "FAIL the live anchor titer changed"; fi
}
trap cleanup EXIT
trap 'exit 1' INT TERM
rm -rf $D $D-system; mkdir -p $D; chmod 755 $D
grep -v '^[[:space:]]*load[[:space:]]' /etc/pf.conf > /var/run/titer-fwfc.pf
( sleep 600 && pfctl -q -f /var/run/titer-fwfc.pf && pfctl -q -a $A -F rules; sysctl -q net.inet.ip.forwarding=$FWD0
  rm -f /var/run/titer-fwfc.pf ) </dev/null >/dev/null 2>&1 &
TIMER=$!
{ cat /var/run/titer-fwfc.pf; echo "anchor \"$A\""; } | pfctl -q -f - || { echo "test_fw_failclosed.sh: pf not hooked"; exit 2; }
sysctl -q net.inet.ip.forwarding=1 >/dev/null

pairif() { ifconfig $1 create && ifconfig $1 rdomain $2 && ifconfig $1 inet $3 up; }
pairif pair91 0 10.97.91.1/24 && pairif pair92 91 10.97.91.2/24 && ifconfig pair92 patch pair91 &&
pairif pair93 0 10.97.92.1/24 && pairif pair94 92 10.97.92.2/24 && ifconfig pair94 patch pair93 &&
ifconfig lo91 inet 127.0.0.1/8 up && ifconfig lo92 inet 127.0.0.1/8 up &&
route -qT91 add default 10.97.91.1 && route -qT92 add default 10.97.92.1 || { echo "test_fw_failclosed.sh: network setup failed"; exit 2; }
cat > $D/srv.py <<'EOF'
import socket, sys
log = open(sys.argv[1], "a", buffering=1)
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("10.97.92.2", 80)); s.listen(16)
while True:
    c, a = s.accept()
    log.write("conn %s\n" % a[0])
    try:
        c.settimeout(3); c.recv(4096)
        c.sendall(b"HTTP/1.0 200 OK\r\nContent-Length: 6\r\n\r\nhello\n")
    except OSError:
        pass
    c.close()
EOF
: > $D/server.log
route -T92 exec python3 $D/srv.py $D/server.log >/dev/null 2>&1 & SRV=$!

install -m 755 "$S/titer" $D/titer || exit 2
cc -std=c11 -O2 -DTITER_BIN="\"$D/titer\"" -o $D/titer-supervise "$S/src/supervise/titer-supervise.c" || exit 2
sed -e "s,/usr/local/sbin/,$D/,g" -e "s,/etc/titer/,$D/,g" \
    -e "s,^\. /etc/rc.d/rc.subr\$,export TITER_JOURNAL=$D/changes.json; . /etc/rc.d/rc.subr," "$RC" > $D/titer.rc
grep -q "TITER_JOURNAL=$D/changes.json" $D/titer.rc || { echo "test_fw_failclosed.sh: the script's copy has no journal"; exit 2; }
install -m 555 $D/titer.rc /etc/rc.d/$N
cat > $D/fwfc.conf <<C
listen 10.97.91.1:299 transparent name=lan
user $U
firewall yes
firewall_interfaces pair91
firewall_ports 80 443
default allow
list nowhere $D/no-such-list.txt
error_log syslog
access_log off
C
chmod 644 $D/fwfc.conf
rules() { pfctl -a $A -sr 2>/dev/null; }
conns() { wc -l < $D/server.log | tr -d ' '; }
get() { route -T91 exec curl -s -m 5 http://10.97.92.2/ 2>&1; }
waitconns() { i=0; while [ "$(conns)" -lt "$1" ] && [ $i -lt 30 ]; do i=$((i + 1)); sleep 0.1; done; }

pre=$(awk '/^rc_pre\(\)/ { on = 1 } on && /^}/ { exit } on' $D/titer.rc)
a=$(printf '%s\n' "$pre" | grep -n 'titer_system apply' | head -1 | cut -d: -f1)
t=$(printf '%s\n' "$pre" | grep -n '{titer} -t ' | head -1 | cut -d: -f1)
ck "rc_pre of the rc.d script runs the apply and the check" "$([ -n "$a" ] && [ -n "$t" ] && echo 1)" "$pre"
i=0; until route -T91 exec nc -z -w 1 10.97.92.2 80 2>/dev/null || [ $i -ge 20 ]; do i=$((i + 1)); sleep 0.2; done
waitconns 1; n0=$(conns)
out=$(get)
waitconns $((n0 + 1))
ck "before the start a client's connection reaches the server" "$([ "$out" = hello ] && [ "$(conns)" = $((n0 + 1)) ] && echo 1)" "$out"

m0=$(wc -l < /var/log/daemon)
out=$(/etc/rc.d/$N -d -f start 2>&1); rc=$?   # rc.d with -d: rc_pre's messages shown (rcctl keeps them)
sleep 0.5
log=$(tail -n +$((m0 + 1)) /var/log/daemon | grep "$N\|titer")
ck "the start fails" "$([ $rc != 0 ] && echo 1)" "$out"
ck "the apply ran before the check, as rc_pre orders them" "$([ -n "$a" ] && [ -n "$t" ] && [ "$a" -lt "$t" ] && echo 1)" "$pre"
ck "the apply (--start) loaded the divert-to of ports 80 and 443 to the listener's port 299" \
    "$(rules | grep -q 'port = 80 .*divert-to 10.97.91.1 port 299' && rules | grep -q 'port = 443 .*divert-to 10.97.91.1 port 299' && echo 1)" "$(rules)"
ck "the check fails, naming the list, and the start ends there" \
    "$(printf '%s\n%s\n' "$out" "$log" | grep -q 'no-such-list.txt' && echo 1)" "$out$log"
ck "titer does not run: nothing listens on port 299, no titer of the test" \
    "$(! fstat 2>/dev/null | grep -q '10.97.91.1:299$' && ! pgrep -f "$D/titer -c $D/fwfc.conf" >/dev/null && echo 1)" "$(fstat | grep ':299$')"
n1=$(conns)
out=$(get)
sleep 0.5
ck "a client's connection to port 80 of the server is refused, not answered" "$([ "$out" != hello ] && echo 1)" "$out"
ck "... and the server saw no connection: the traffic is refused, never passed around titer" "$([ "$(conns)" = "$n1" ] && echo 1)" "$(conns) $n1"
out=$($J $D/titer system undo 2>&1); rc=$?
ck "titer system undo empties the anchor" "$([ $rc = 0 ] && [ -z "$(rules)" ] && echo 1)" "$out"
n2=$(conns)
out=$(get)
waitconns $((n2 + 1))
ck "afterwards the same connection reaches the server again" "$([ "$out" = hello ] && [ "$(conns)" = $((n2 + 1)) ] && echo 1)" "$out"
echo "test_fw_failclosed: $pass passed, $fail failed"
[ "$fail" = 0 ]
