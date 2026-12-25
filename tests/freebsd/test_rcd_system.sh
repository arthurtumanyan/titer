#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
# FreeBSD, as root, with the package installed: the system changes of a titer service with firewall yes, made and taken
# back through the rc(8) script, titerctl and the package's removal script. The profile fwtest
# (/usr/local/etc/titer/fwtest.conf) runs in a vnet jail r (path /, so the installed rc script, daemon(8),
# titer-supervise and titer; its own pf, with 'anchor "titer"' and 'pass all', and its own forwarding sysctl), so the
# host's pf and forwarding are never touched. The journal is the system's (/var/db/titer-system/changes.json): the
# test refuses to run when it records anything. Checked: service titer start applies (the anchor holds the rdr-to of
# the listener, forwarding on), titerctl changes [--json] and titer system status list the anchor and the sysctl, a
# restart keeps them, the stop empties the anchor and keeps the forwarding (undo --stop), the package's pre-deinstall
# keeps everything at an upgrade (PKG_UPGRADE=true) and takes everything back at a removal, titerctl undo takes
# everything back. usage: doas sh tests/freebsd/test_rcd_system.sh [PRE_DEINSTALL]
set -u
E=/usr/local/etc/titer
C=$E/fwtest.conf
P=/var/run/titer-fwtest.pid
PD=$(realpath "${1:-$(dirname "$0")/../../packaging/freebsd/pkg/pre-deinstall}")
pass=0 fail=0
chk() { d=$1; shift; if "$@"; then pass=$((pass+1)); echo "ok   $d"; else fail=$((fail+1)); echo "FAIL $d"; fi; }
within() { n=$1; shift; while [ "$n" -gt 0 ]; do "$@" && return 0; sleep 0.1; n=$((n-1)); done; "$@"; }
[ "$(id -u)" = 0 ] || { echo "test_rcd_system.sh: run as root"; exit 2; }
[ -x /usr/local/etc/rc.d/titer ] || { echo "test_rcd_system.sh: the package is not installed"; exit 2; }
/usr/local/sbin/titer system status 2>&1 | grep -q '^no system changes recorded' ||
	{ echo "test_rcd_system.sh: the system's journal records changes; not run"; exit 2; }
U=$(sysrc -n titer_user 2>/dev/null); U=${U:-titer}
E0=
acc0=$(ls /var/db/titer-system/accepted-*.conf 2>/dev/null)
cleanup() {
	jexec r service titer onestop fwtest >/dev/null 2>&1
	jexec r /usr/local/sbin/titer system undo >/dev/null 2>&1
	[ -n "$E0" ] && { jexec r ifconfig $E0 destroy 2>/dev/null || ifconfig $E0 destroy 2>/dev/null; }
	jail -r r 2>/dev/null
	rm -f $C /var/run/titer/fwtest.* /var/tmp/titer-fwtest-pf.conf
	for f in /var/db/titer-system/accepted-*.conf; do      # the accepted copy of the test's plan, nothing else
		[ -f "$f" ] && ! echo "$acc0" | grep -qx "$f" && rm -f "$f"
	done
}
trap cleanup EXIT
kldload -n pf if_epair
E0=$(ifconfig epair create)
jail -c name=r persist vnet vnet.interface=$E0 path=/ host.hostname=r
jexec r ifconfig lo0 inet 127.0.0.1/8 up
jexec r ifconfig $E0 inet 10.99.1.1/24 up
jexec r sysctl -q net.inet.ip.forwarding=0 >/dev/null
printf 'anchor "titer"\npass all\n' > /var/tmp/titer-fwtest-pf.conf
jexec r pfctl -q -f /var/tmp/titer-fwtest-pf.conf; jexec r pfctl -q -e 2>/dev/null
fwd() { jexec r sysctl -n net.inet.ip.forwarding; }
rules() { jexec r pfctl -a titer -sr 2>/dev/null; }
loaded() { rules | grep -q "pass in quick on $E0 inet proto tcp .* port = http .*rdr-to 127.0.0.1 port 299"; }
running() { [ -f $P ] && [ -n "$(pgrep -f "^/usr/local/sbin/titer -c $C\$")" ]; }
listed() { o=$(jexec r "$@" 2>&1); echo "$o" | grep -q 'pf anchor titer' && echo "$o" | grep -q 'net.inet.ip.forwarding'; }
cat > $C <<CONF
listen 0.0.0.0:299 transparent name=lan
user $U
firewall yes
firewall_interfaces $E0
firewall_ports 80
forwarding ipv4
default allow
admin_socket /var/run/titer/fwtest.sock
pid_file /var/run/titer/fwtest.pid
error_log syslog
access_log off
CONF
chown $U:$U $C; chmod 640 $C
# titer.conf is titer_user's, as packaged: root accepts its plan once, as an administrator does with the command the
# first apply names (the warning of that apply reaches the terminal and syslog through the rc script)
n0=$(grep -c 'titer-fwtest.*apply --accept=' /var/log/messages)
out=$(jexec r service titer start fwtest 2>&1)
chk "start before the plan is accepted: the --accept command on the terminal and in syslog (tag titer-fwtest)" \
	eval 'echo "$out" | grep -q "apply --accept=" &&
	within 50 eval "[ \$(grep -c \"titer-fwtest.*apply --accept=\" /var/log/messages) -gt $n0 ]"'
chk "start before the plan is accepted: nothing loaded" eval '[ -z "$(rules)" ] && [ "$(fwd)" = 0 ]'
jexec r service titer stop fwtest >/dev/null 2>&1
within 50 eval '! running'
acc=$(echo "$out" | sed -n 's/.*\(apply --accept=[0-9a-f]*\) .*/\1/p' | head -n 1)
jexec r /usr/local/sbin/titer system $acc -c $C >/dev/null 2>&1
jexec r /usr/local/sbin/titer system undo >/dev/null 2>&1

out=$(jexec r service titer start fwtest 2>&1); echo "$out" | sed "s/^/     /"
chk "service titer start: titer runs" within 50 running
chk "service titer start: the anchor holds the rdr-to of the listener, forwarding on" eval 'loaded && [ "$(fwd)" = 1 ]'
chk "titerctl changes lists the anchor and the sysctl" listed titerctl changes
chk "titerctl changes --json: JSON naming both" eval 'jexec r titerctl changes --json | python3 -c "import json,sys; t=json.dumps(json.load(sys.stdin)); sys.exit(0 if \"pf-anchor\" in t and \"net.inet.ip.forwarding\" in t else 1)"'
chk "titer system status lists the anchor and the sysctl" listed /usr/local/sbin/titer system status
jexec r service titer restart fwtest >/dev/null 2>&1
chk "restart: titer runs, the anchor and the forwarding in place" eval 'within 50 running && loaded && [ "$(fwd)" = 1 ]'
jexec r service titer stop fwtest >/dev/null 2>&1
chk "stop: titer ends, the anchor is empty, the forwarding stays (undo --stop)" \
	eval 'within 50 eval "! running" && [ -z "$(rules)" ] && [ "$(fwd)" = 1 ]'

jexec r service titer start fwtest >/dev/null 2>&1
within 50 running
jexec r env PKG_UPGRADE=true PKG_PREFIX=/usr/local sh "$PD" >/dev/null 2>&1
chk "pre-deinstall at an upgrade (PKG_UPGRADE=true): the anchor and the forwarding kept" eval 'loaded && [ "$(fwd)" = 1 ]'
jexec r service titer stop fwtest >/dev/null 2>&1
within 50 eval '! running'
jexec r env PKG_PREFIX=/usr/local sh "$PD" >/dev/null 2>&1
chk "pre-deinstall at a removal: the anchor empty, the forwarding as before titer (0), the journal empty" \
	eval '[ -z "$(rules)" ] && [ "$(fwd)" = 0 ] && /usr/local/sbin/titer system status 2>&1 | grep -q "^no system changes recorded"'

jexec r service titer start fwtest >/dev/null 2>&1
within 50 running
chk "started again: the changes recorded again" eval 'loaded && listed titerctl changes'
jexec r titerctl undo >/dev/null 2>&1
chk "titerctl undo: the anchor empty, the forwarding 0, titerctl changes lists nothing" \
	eval '[ -z "$(rules)" ] && [ "$(fwd)" = 0 ] && ! listed titerctl changes'

echo "test_rcd_system.sh: $pass passed, $fail failed"
[ $fail = 0 ]
