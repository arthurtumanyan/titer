#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
# OpenBSD, as root: titer system apply of a pf text larger than a pipe's buffer. The table <titer_local> holds every
# address of the machine: an interface lo97 with 3000 addresses makes the anchor's text exceed 60,000 bytes, which
# titer refused before ("pfctl: input too long"), so that titer could not start. A list of 1,000,000 names does not
# change the plan. usage: doas sh tests/openbsd/test_pf_large.sh [TREE]; TREE: a test build of the anchor titer-test
# (gmake PF_ANCHOR_TEST=titer-test). The firewall's interface is pair97 of the test (no traffic): pf's main ruleset
# calls the anchor titer-test while the test runs (/etc/pf.conf with that line, from memory; a timer loads
# /etc/pf.conf again after 10 minutes should the test be killed), the journal is $D/changes.json; the live anchor
# titer is compared before and after.
set -u
T=$(cd "${1:-.}" && pwd)
A=titer-test
D=/var/titer-pflarge
pass=0 fail=0
chk() { d=$1; shift; if "$@"; then pass=$((pass+1)); echo "ok   $d"; else fail=$((fail+1)); echo "FAIL $d"; fi; }
[ "$(id -u)" = 0 ] || { echo "test_pf_large.sh: run as root"; exit 2; }
"$T/titer" -V | grep -q "^pf anchor: $A " || { echo "test_pf_large.sh: $T/titer is not a test build of the anchor $A"; exit 2; }
live() { pfctl -a titer -sr 2>/dev/null | sha256; }
LIVE0=$(live)
J="env TITER_JOURNAL=$D/changes.json"
cleanup() {
	[ -f $D/changes.json ] && $J "$T/titer" system undo >/dev/null 2>&1
	pfctl -q -a $A -F rules 2>/dev/null; pfctl -q -a $A -F Tables 2>/dev/null
	ifconfig lo97 destroy 2>/dev/null; ifconfig pair97 destroy 2>/dev/null
	[ -f /var/run/titer-pflarge.pf ] && pfctl -q -f /var/run/titer-pflarge.pf
	[ -n "${TIMER:-}" ] && { pkill -P $TIMER sleep; kill $TIMER; } 2>/dev/null
	rm -f /var/run/titer-pflarge.pf; rm -rf $D
	if [ "$(live)" = "$LIVE0" ]; then echo "ok   the live anchor titer is unchanged"; else echo "FAIL the live anchor titer changed"; fi
}
trap cleanup EXIT
trap 'exit 1' INT TERM
rm -rf $D; mkdir -p $D; chmod 755 $D
grep -v '^[[:space:]]*load[[:space:]]' /etc/pf.conf > /var/run/titer-pflarge.pf
( sleep 600 && pfctl -q -f /var/run/titer-pflarge.pf && pfctl -q -a $A -F rules; rm -f /var/run/titer-pflarge.pf ) \
    </dev/null >/dev/null 2>&1 &
TIMER=$!
{ cat /var/run/titer-pflarge.pf; echo "anchor \"$A\""; } | pfctl -q -f - || { echo "test_pf_large.sh: pf not hooked"; exit 2; }
IF=pair97 IP=10.97.97.1
ifconfig pair97 create && ifconfig pair97 inet $IP/24 up || exit 2
ifconfig lo97 create && ifconfig lo97 inet 127.97.0.1/32 up || exit 2
i=1
while [ $i -lt 3000 ]; do
	ifconfig lo97 inet 127.97.$((i / 250)).$((i % 250 + 1))/32 alias || exit 2
	i=$((i + 1))
done
python3 -c 'import sys
with open(sys.argv[1], "w") as f:
    for i in range(1000000):
        f.write("n%d.example\n" % i)' $D/big.list
printf 'listen %s:18097 transparent name=tp\nfirewall yes\nfirewall_interfaces %s\nfirewall_ports 80 443\nfirewall_forward deny\n' \
    "$IP" "$IF" > $D/plain.conf
{ cat $D/plain.conf; echo "list ads $D/big.list format plain"; echo "rules $D/rules.conf"; } > $D/list.conf
echo "list ads -> deny" > $D/rules.conf
chmod 644 $D/*.conf

"$T/titer" system show -c $D/plain.conf > $D/plain.show 2>&1
size=$(sed -n '/^pfctl/,/^EOF/p' $D/plain.show | wc -c)
chk "the plan's pf text with 3000 more addresses exceeds 60,000 bytes ($size)" [ "$size" -gt 60000 ]
"$T/titer" system show -c $D/list.conf > $D/list.show 2>&1
sed 1d $D/plain.show > $D/plain.pf; sed 1d $D/list.show > $D/list.pf
chk "a list of 1,000,000 names leaves the plan's pf text as it is" cmp -s $D/plain.pf $D/list.pf
cmp -s $D/plain.pf $D/list.pf || diff $D/plain.pf $D/list.pf | cut -c1-200 | head -4
$J "$T/titer" system apply -c $D/list.conf > $D/apply.out 2>&1; rc=$?
chk "titer system apply loads it (rc 0, no 'input too long')" eval '[ $rc = 0 ] && ! grep -q "input too long" $D/apply.out'
[ $rc = 0 ] || cut -c1-300 $D/apply.out | tail -4
n=$(pfctl -a $A -t titer_local -T show 2>/dev/null | wc -l)
chk "the anchor's table titer_local holds the 3000 addresses ($n entries)" [ "$n" -ge 3000 ]
$J "$T/titer" system undo > /dev/null 2>&1
chk "titer system undo empties the anchor" eval '[ -z "$(pfctl -a $A -sr 2>/dev/null)" ]'

echo "test_pf_large: $pass passed, $fail failed"
[ $fail = 0 ]
