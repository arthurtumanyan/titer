#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
# OpenBSD, as root: titer system undo --low-port decides from the kernel's file table
# whether a live titer holds the port of 1024 or above that a firewall of an earlier release diverts to.
# usage: doas sh tests/openbsd/test_lowport.sh [TREE [EARLIER]]   (TREE: a source tree with a test build, make
# PF_ANCHOR_TEST=titer-test; titer -V names the anchor titer-test. EARLIER: a test build of a release that only warned
# of such a listener, for the upgrade case)
#
# The earlier release's state is made as that release left it: titer system apply of a titer.conf on port 299 (the
# journal's entry and the anchor's divert-to rules), then the anchor's rules loaded again with port 8443. The main
# ruleset is made to call titer-test while the test runs (/etc/pf.conf without its "load anchor" lines, with anchor
# "titer-test" added; the file is not changed) and loaded again without that line at the end; the anchor titer of a
# router in service is compared before and after and never loaded. A timer puts the main ruleset back should the test
# be killed. Network: pair81 10.97.81.1/24 (firewall_interfaces), nothing behind it; the holders listen on
# 10.97.81.1:8443, the divert-to target.
# Checked: a titer of this binary holding 8443 keeps the firewall (status 3); stopped, the firewall is taken back
# (status 0); a copy of titer under another path, another program, a replaced binary run without titer-supervise, and
# holders of another user than root or the service user keep nothing; a replaced binary (unlinked by an upgrade)
# under titer-supervise of root or of the service user keeps it; undo --low-port -c of another configuration takes nothing
# back (the anchor is one configuration's). With EARLIER: that release's titer serves 8443 under the service
# user's titer-supervise, its binary is replaced by this one, and the steps of the rc script's upgrade (titer -t, titer system
# apply, SIGUSR2 to the supervisor) keep it serving with its firewall; undo --low-port keeps the firewall (status 3)
# until that titer is stopped.
set -u
S=${1:-.}; case $S in /*) ;; *) S=$PWD/$S;; esac
OLD=${2:-}; case $OLD in ""|/*) ;; *) OLD=$PWD/$OLD;; esac
A=titer-test
D=/var/run/titer-lowport
U=_titer
[ "$(id -u)" = 0 ] || { echo "test_lowport.sh: needs root"; exit 2; }
"$S/titer" -V | grep -q "^pf anchor: $A " || { echo "test_lowport.sh: $S/titer is not a test build of the anchor $A"; exit 2; }
command -v python3 > /dev/null || { echo "test_lowport.sh: needs python3"; exit 2; }
live() { pfctl -a titer -sr 2>/dev/null | sha256; }
LIVE0=$(live)
rm -rf $D; mkdir -p $D/bin $D/u; chmod 755 $D $D/bin; chown $U $D/u
grep -v '^[[:space:]]*load[[:space:]]' /etc/pf.conf > $D/pf.main0
{ cat $D/pf.main0; echo "anchor \"$A\""; } > $D/pf.main1
export TITER_JOURNAL=$D/changes.json
fail=0 n=0
ck() { n=$((n+1)); if [ "$2" = 1 ]; then echo "ok   $1"; else echo "FAIL $1"; fail=$((fail+1)); fi; }
PIDS=
cleanup() {
	[ -n "$PIDS" ] && kill $PIDS 2>/dev/null
	pkill -f "$D/" 2>/dev/null
	[ -n "${TIMER:-}" ] && { pkill -P $TIMER sleep; kill $TIMER; } 2>/dev/null; rm -f /var/run/titer-lowport.pf
	sleep 1
	[ -f $D/changes.json ] && $D/bin/titer system undo -c $D/hp.conf >/dev/null 2>&1
	pfctl -q -a $A -F rules 2>/dev/null; pfctl -q -a $A -F Tables 2>/dev/null
	pfctl -q -f $D/pf.main0 2>/dev/null
	ifconfig pair81 destroy 2>/dev/null
	if [ "$(live)" = "$LIVE0" ]; then echo "ok   the live anchor titer is unchanged"; else echo "FAIL the live anchor titer changed"; fi
	rm -rf $D $D-system
}
trap cleanup EXIT
trap 'exit 1' INT TERM
cp $D/pf.main0 /var/run/titer-lowport.pf
( sleep 600 && pfctl -q -f /var/run/titer-lowport.pf && pfctl -q -a $A -F rules; rm -f /var/run/titer-lowport.pf ) \
	</dev/null >/dev/null 2>&1 &
TIMER=$!
ifconfig pair81 create && ifconfig pair81 inet 10.97.81.1/24 up && ifconfig pair81 inet6 fd97:81::1/64 || { echo "test_lowport.sh: pair81 not set up"; exit 2; }
pfctl -q -f $D/pf.main1 || { echo "test_lowport.sh: the main ruleset with the anchor $A not loaded"; exit 2; }

install -m 755 "$S/titer" $D/bin/titer || exit 2
T=$D/bin/titer
# a titer-supervise that starts $D/bin/titer, as the package's starts /usr/local/sbin/titer
cc -std=c11 -O2 -DTITER_BIN="\"$D/bin/titer\"" -o $D/bin/titer-supervise "$S/src/supervise/titer-supervise.c" || exit 2

cat > $D/hp.conf <<C
listen 10.97.81.1:299 transparent name=lan
firewall yes
firewall_interfaces pair81
firewall_ports 80
error_log stderr
C
printf 'listen 10.97.81.1:8443 proxy name=inst\nuser root\nerror_log stderr\n' > $D/inst.conf
rules() { pfctl -a $A -sr 2>/dev/null; }
diverts() { rules | grep -q "divert-to 10.97.81.1 port $1"; }
hp_setup() {    # the earlier release's state: true when made
	$T system undo -c $D/hp.conf >/dev/null 2>&1
	sed -i 's/:8443 transparent/:299 transparent/' $D/hp.conf
	$T system apply -c $D/hp.conf > $D/out 2>&1 && diverts 299 &&
		rules | sed 's/ port 299$/ port 8443/; s/ port 299 / port 8443 /' > $D/hp8443.pf &&
		pfctl -q -a $A -f $D/hp8443.pf && diverts 8443 &&
		sed -i 's/:299 transparent/:8443 transparent/' $D/hp.conf
}
# a listener on 8443 within 10 s; a check fails when none comes (the case then proves nothing)
listening() { i=0; until fstat 2>/dev/null | grep -q ':8443$' ; do i=$((i+1)); [ $i -lt 100 ] || { ck "a listener on 8443 started" 0; return 1; }; sleep 0.1; done; }
gone() { i=0; while fstat 2>/dev/null | grep -q ':8443$'; do i=$((i+1)); [ $i -lt 100 ] || return 1; sleep 0.1; done; }
msg() { tr "\n" " " < "$1" 2>/dev/null | cut -c1-200; }
undo_lp() { $T system undo --low-port "$@" > $D/lp.out 2>&1; echo $?; }

if hp_setup; then
	r=$(undo_lp -c $D/hp.conf)
	ck "no titer on 8443: undo --low-port -c status 0, the divert-to port 8443 taken back ($(msg $D/lp.out))" \
		"$([ "$r" = 0 ] && ! diverts 8443 && echo 1)"
else
	ck "the earlier release's state made ($(msg $D/out))" 0
fi

if hp_setup; then
	$T -c $D/inst.conf 2> $D/inst.err & P=$!; PIDS="$PIDS $P"
	listening
	r=$(undo_lp)
	ck "a titer of this binary holds 8443: status 3, the firewall kept ($(msg $D/lp.out))" "$([ "$r" = 3 ] && diverts 8443 && echo 1)"
	kill $P; wait $P 2>/dev/null; gone
	r=$(undo_lp)
	ck "... that titer stopped: status 0, taken back" "$([ "$r" = 0 ] && ! diverts 8443 && echo 1)"
fi

# pf's divert-to reaches a socket bound to its address alone: a titer of this binary on 127.0.0.1:8443 or on any
# address does not serve the redirect to 10.97.81.1:8443, which any user may then bind
for a in 127.0.0.1 0.0.0.0; do
	if hp_setup; then
		printf 'listen %s:8443 proxy name=inst\nopen_proxy yes\nuser root\nerror_log stderr\n' $a > $D/other-addr.conf
		$T -c $D/other-addr.conf 2> $D/inst.err & P=$!; PIDS="$PIDS $P"
		if listening; then
			r=$(undo_lp)
			ck "a titer of this binary on $a:8443 (not the divert-to address): status 0, taken back ($(msg $D/lp.out))" \
				"$([ "$r" = 0 ] && ! diverts 8443 && echo 1)"
		fi
		kill $P; wait $P 2>/dev/null; gone
	fi
done

if hp_setup; then
	cp $T $D/copy-of-titer
	$D/copy-of-titer -c $D/inst.conf 2> $D/inst.err & P=$!; PIDS="$PIDS $P"
	listening
	r=$(undo_lp)
	ck "a copy of titer under another path on 8443: status 0, taken back" "$([ "$r" = 0 ] && ! diverts 8443 && echo 1)"
	kill $P; wait $P 2>/dev/null; gone
fi

if hp_setup; then
	python3 -c 'import socket,time; s=socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("10.97.81.1", 8443)); s.listen(); time.sleep(60)' & P=$!
	PIDS="$PIDS $P"
	listening
	r=$(undo_lp)
	ck "another program on 8443: status 0, taken back" "$([ "$r" = 0 ] && ! diverts 8443 && echo 1)"
	kill $P; wait $P 2>/dev/null; gone
fi

# a package upgrade: the running binary's file replaced (a new inode at the same path; the old one unlinked)
replace() { cp "$S/titer" $D/bin/titer.new && chmod 755 $D/bin/titer.new && mv -f $D/bin/titer.new $D/bin/titer; }
if hp_setup; then
	$D/bin/titer-supervise -c $D/inst.conf 2> $D/sup.err & P=$!; PIDS="$PIDS $P"
	listening
	replace
	r=$(undo_lp)
	ck "an upgraded titer (its binary replaced) started by root's titer-supervise holds 8443: status 3, kept ($(msg $D/lp.out))" \
		"$([ "$r" = 3 ] && diverts 8443 && echo 1)"
	kill $P; wait $P 2>/dev/null; gone
	r=$(undo_lp)
	ck "... stopped: status 0, taken back" "$([ "$r" = 0 ] && ! diverts 8443 && echo 1)"
fi

if hp_setup; then
	$T -c $D/inst.conf 2> $D/inst.err & P=$!; PIDS="$PIDS $P"
	listening
	replace
	r=$(undo_lp)
	ck "a replaced binary run without titer-supervise on 8443: status 0, taken back" "$([ "$r" = 0 ] && ! diverts 8443 && echo 1)"
	kill $P; wait $P 2>/dev/null; gone
fi

# the rc script's supervisor runs as the service user (daemon_user _titer) unless the start needs ports below 1024:
# a replaced binary under that titer-supervise holds the port as well
if hp_setup; then
	printf 'listen 10.97.81.1:8443 proxy name=inst\nerror_log stderr\n' > $D/u/inst.conf; chmod 644 $D/u/inst.conf
	su -s /bin/sh $U -c "$D/bin/titer-supervise -c $D/u/inst.conf > /dev/null 2>&1 &"
	if listening; then
		replace
		r=$(undo_lp)
		ck "an upgraded titer under the service user's titer-supervise holds 8443: status 3, kept ($(msg $D/lp.out))" \
			"$([ "$r" = 3 ] && diverts 8443 && echo 1)"
	fi
	pkill -U $U -xf "$D/bin/titer-supervise -c $D/u/inst.conf"; gone
fi

# a holder of another user than root or the service user: this binary run by nobody, and nobody's
# replaced copy of titer under nobody's own titer-supervise (a shell of that name), keep nothing
if hp_setup; then
	su -s /bin/sh nobody -c "$T -c $D/u/inst.conf > /dev/null 2>&1 &"
	if listening; then
		r=$(undo_lp)
		ck "this binary run by nobody on 8443: status 0, taken back ($(msg $D/lp.out))" "$([ "$r" = 0 ] && ! diverts 8443 && echo 1)"
	fi
	pkill -U nobody -f "$D/" 2>/dev/null; gone
fi
if hp_setup; then
	mkdir -p $D/n; cp /bin/sh $D/n/titer-supervise; cp $T $D/n/titer; chown -R nobody $D/n
	su -s /bin/sh nobody -c "$D/n/titer-supervise -c '$D/n/titer -c $D/u/inst.conf; :' > /dev/null 2>&1 &"
	if listening; then
		rm -f $D/n/titer
		r=$(undo_lp)
		ck "nobody's titer (unlinked) under nobody's titer-supervise: status 0, taken back" "$([ "$r" = 0 ] && ! diverts 8443 && echo 1)"
	fi
	pkill -U nobody -f "$D/" 2>/dev/null; gone
fi

if hp_setup; then
	printf 'listen 10.97.81.1:298 transparent name=other\nerror_log stderr\n' > $D/other.conf
	r=$(undo_lp -c $D/other.conf)
	ck "undo --low-port -c of another configuration: status 3, the anchor of hp.conf kept ($(msg $D/lp.out))" \
		"$([ "$r" = 3 ] && diverts 8443 && echo 1)"
	r=$(undo_lp -c $D/hp.conf)
	ck "... -c of hp.conf itself: status 0, taken back" "$([ "$r" = 0 ] && ! diverts 8443 && echo 1)"
fi

# the start's apply (--start) of the configuration on 8443, which titer -t refuses: the earlier release's firewall
# that diverts to 8443 is taken back by the apply that fails; a reload's apply keeps it (1401)
if hp_setup; then
	$T system apply -c $D/hp.conf > $D/out 2>&1; rc=$?
	ck "a reload's apply of the configuration on 8443: refused, the divert-to port 8443 kept" "$([ $rc != 0 ] && diverts 8443 && echo 1)"
	$T system apply --start -c $D/hp.conf > $D/out 2>&1; rc=$?
	ck "the start's apply (--start): refused, the divert-to port 8443 taken back ($(msg $D/out))" \
		"$([ $rc != 0 ] && ! diverts 8443 && echo 1)"
fi

# protocol and family: the earlier release's anchor with a udp target (port 443 diverted to udp 8443)
# and an IPv6 target (fd97:81::1 port 8443) besides the tcp one; a titer on tcp of 10.97.81.1 alone holds neither
targets() {     # targets udp|v6: the anchor of hp_setup with the udp target, or with the udp and the IPv6 target
	{ cat $D/hp8443.pf
	  echo "pass in quick on pair81 inet proto udp from any to any port 443 divert-to 10.97.81.1 port 8443"
	  [ $1 = v6 ] && echo "pass in quick on pair81 inet6 proto tcp from any to any port 80 divert-to fd97:81::1 port 8443"
	  true; } > $D/extra.pf &&
	pfctl -q -a $A -f $D/extra.pf && rules | grep -q 'inet proto udp .*divert-to 10.97.81.1 port 8443' &&
	{ [ $1 = udp ] || rules | grep -q 'divert-to fd97:81::1 port 8443'; }
}
for c in "udp:listen 10.97.81.1:8443 proxy name=inst:a titer on tcp alone does not hold the udp target" \
         "v6:listen 10.97.81.1:8443 dns name=inst:a titer on IPv4 (tcp and udp) does not hold the IPv6 target"; do
	k=${c%%:*}; rest=${c#*:}; conf=${rest%:*}; what=${rest##*:}    # the address holds a colon: split at the last
	if hp_setup && targets $k; then
		printf '%s\nopen_proxy yes\nuser root\nerror_log stderr\n' "$conf" > $D/pf-$k.conf
		$T -c $D/pf-$k.conf 2> $D/inst.err & P=$!; PIDS="$PIDS $P"
		if listening; then
			r=$(undo_lp)
			ck "$what: status 0, taken back ($(msg $D/lp.out))" "$([ "$r" = 0 ] && ! diverts 8443 && echo 1)"
		fi
		kill $P; wait $P 2>/dev/null; gone
	else
		ck "the anchor with the $k target made ($(rules | tr '\n' ' ' | cut -c1-200))" 0
	fi
done
# the positive controls: a titer holding tcp and udp of 10.97.81.1 holds the udp target too; with tcp of fd97:81::1
# as well, the IPv6 target
for c in "udp:listen 10.97.81.1:8443 dns name=inst:a titer on tcp and udp of the address holds the tcp and the udp target" \
         "v6:listen 10.97.81.1:8443 dns name=inst
listen [fd97:81::1]:8443 dns name=inst6:a titer on both families holds the IPv6 target too"; do
	k=${c%%:*}; rest=${c#*:}; conf=${rest%:*}; what=${rest##*:}
	if hp_setup && targets $k; then
		printf '%s\nopen_proxy yes\nuser root\nerror_log stderr\n' "$conf" > $D/pf-$k.conf
		$T -c $D/pf-$k.conf 2> $D/inst.err & P=$!; PIDS="$PIDS $P"
		if listening; then
			sleep 0.3
			r=$(undo_lp)
			ck "$what: status 3, kept ($(msg $D/lp.out))" "$([ "$r" = 3 ] && diverts 8443 && echo 1)"
		fi
		kill $P; wait $P 2>/dev/null; gone
	fi
done

# a package upgrade from a release that only warned: its titer serves 8443 (transparent, firewall yes) under root's
# titer-supervise; the binary is replaced, then the rc script's upgrade steps run with the new one
if [ -n "$OLD" ]; then
	$T system undo -c $D/hp.conf >/dev/null 2>&1
	install -m 755 "$OLD" $D/bin/titer
	sed -i 's/:299 transparent/:8443 transparent/' $D/hp.conf
	$D/bin/titer system apply -c $D/hp.conf > $D/out 2>&1
	ck "the earlier release applies the firewall of a listener on 8443 ($(msg $D/out))" "$(diverts 8443 && echo 1)"
	chmod 644 $D/hp.conf
	su -s /bin/sh $U -c "$D/bin/titer-supervise -c $D/hp.conf 2> $D/u/sup.err & echo \$! > $D/u/sup.pid"
	P=$(cat $D/u/sup.pid); PIDS="$PIDS $P"
	listening; before=$(pgrep -P $P -x titer)   # the supervisor's titer child (not its map reader)
	replace
	out=$($D/bin/titer -t -c $D/hp.conf 2>&1); rc=$?
	ck "the new binary's check refuses the earlier configuration (the rc script's upgrade stops there)" \
		"$([ $rc != 0 ] && printf '%s' "$out" | grep -q 'a port below 1024 is needed' && echo 1)"
	$D/bin/titer system apply -c $D/hp.conf > $D/out 2>&1; rc=$?
	ck "an apply of the new binary (no --start) refuses it and keeps the loaded firewall" "$([ $rc != 0 ] && diverts 8443 && echo 1)"
	r=$(undo_lp)
	ck "undo --low-port (the package's @exec-update): status 3, the firewall kept for the running earlier titer ($(msg $D/lp.out))" \
		"$([ "$r" = 3 ] && diverts 8443 && echo 1)"
	kill -USR2 $P; sleep 3
	now=$(pgrep -P $P -x titer)
	ck "a hand-over asked anyway (SIGUSR2): the new titer refuses, the earlier titer (pid $before) serves on ($now)" \
		"$([ -n "$before" ] && [ "$now" = "$before" ] && fstat -p $before | grep -q ':8443$' && diverts 8443 && echo 1)"
	kill $P; gone
	r=$(undo_lp)
	ck "... stopped: undo --low-port status 0, taken back" "$([ "$r" = 0 ] && ! diverts 8443 && echo 1)"
	install -m 755 "$S/titer" $D/bin/titer
fi

echo "$n checks, $fail failed"
[ $fail = 0 ] || { sed 's/^/     /' $D/lp.out $D/inst.err $D/sup.err $D/u/sup.err 2>/dev/null | tail -20; exit 1; }
