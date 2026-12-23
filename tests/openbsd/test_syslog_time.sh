#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
# OpenBSD, as root: the time of titer's own syslog lines (error_log syslog, access_log syslog) is the system's, as
# syslogd stamps it, whatever zone titer's process sees. titer runs with TZ set to a zone at least 2 hours from the
# system's (as a titer in a chroot with another /etc/localtime sees it); each of its lines in /var/log/daemon must be
# stamped within 60 s of the system's time, not with the time of that zone.
# usage: sh tests/openbsd/test_syslog_time.sh [TITER]
set -u
T=${1:-./titer}; case $T in /*) ;; *) T=$PWD/$T;; esac
D=/var/run/titer-systime
P=39187
LOG=/var/log/daemon
[ "$(id -u)" = 0 ] || { echo "test_syslog_time.sh: needs root"; exit 2; }
[ -x "$T" ] || { echo "test_syslog_time.sh: no titer at $T"; exit 2; }
! netstat -an -f inet | grep -q "127\.0\.0\.1\.$P .*LISTEN" || { echo "test_syslog_time.sh: port $P is in use"; exit 2; }
fail=0 n=0
ck() { n=$((n+1)); if [ "$2" = 1 ]; then echo "ok   $1"; else echo "FAIL $1"; fail=$((fail+1)); fi; }
# wait_for COND SECONDS: COND (a command) true within the bound
wait_for() { i=0; until eval "$1" || [ $i -ge $(($2 * 10)) ]; do i=$((i+1)); sleep 0.1; done; eval "$1"; }
cleanup() {
	[ -n "${TP:-}" ] && kill "$TP" 2>/dev/null && wait_for "! kill -0 $TP 2>/dev/null" 5
	rm -rf $D
}
trap cleanup EXIT
trap 'exit 1' INT TERM

# a zone at least 2 hours from the system's offset (seconds east of UTC from date +%z)
off() { z=$(env ${1:+TZ=$1} date +%z); s=${z%????}; h=${z#?}; h=${h%??}; m=${z#???}; o=$(( (${h#0} * 60 + ${m#0}) * 60 ))
	[ "$s" = - ] && o=$((-o)); echo $o; }
sys=$(off)
Z=''
for z in Pacific/Kiritimati Pacific/Pago_Pago Asia/Tokyo America/New_York; do
	[ -f /usr/share/zoneinfo/$z ] || continue
	d=$(( $(off $z) - sys )); [ $d -lt 0 ] && d=$((-d))
	[ $d -ge 7200 ] && { Z=$z; break; }
done
[ -n "$Z" ] || { echo "test_syslog_time.sh: no zone 2 hours from the system's"; exit 2; }
echo "titer's zone: $Z ($(env TZ=$Z date +%z)), the system's: $(date +%z)"

rm -rf $D; mkdir -p $D; chmod 755 $D
cat > $D/titer.conf <<EOF
listen 127.0.0.1:$P proxy
pid_file $D/titer.pid
error_log syslog
access_log syslog
EOF
mark="titer-systime-$$-$(date +%s)"
logger -p daemon.notice -t titer-systime "$mark"
wait_for "grep -q '$mark' $LOG" 5
start=$(grep -n "$mark" $LOG | tail -n 1 | cut -d: -f1)
env TZ=$Z "$T" -c $D/titer.conf >/dev/null 2>&1 &
TP=$!
started() { tail -n +"$start" $LOG | grep -q "titer\[$TP\]: started"; }
wait_for started 10
ck "titer started with TZ=$Z and logged to syslog" "$(started && echo 1)"
# one connection, for an access log line (the proxy answers 502: nothing listens on port 9)
curl -s -o /dev/null -m 5 -x http://127.0.0.1:$P http://127.0.0.1:9/systime >/dev/null 2>&1
acc() { tail -n +"$start" $LOG | grep "titer\[$TP\]: " | grep -qE " 127\.0\.0\.1:9 .*rule="; }
wait_for acc 5
ck "an access log line of the connection in syslog" "$(acc && echo 1)"
now=$(date +%s)
# each line of this titer: its stamp (the first three fields) against the system's time
bad=0 seen=0
tail -n +"$start" $LOG | grep "titer\[$TP\]: " > $D/lines
while read -r mo dy hms rest; do
	t=$(date -j -f "%b %e %H:%M:%S" "$mo $dy $hms" +%s 2>/dev/null) || { bad=$((bad+1)); continue; }
	d=$((now - t)); [ $d -lt 0 ] && d=$((-d))
	seen=$((seen+1))
	[ $d -le 60 ] || { bad=$((bad+1)); echo "     off by $d s: $mo $dy $hms $rest" | cut -c1-160; }
done < $D/lines
ck "titer's $seen syslog line(s) stamped with the system's time (within 60 s), not $Z's" \
	"$([ $seen -ge 2 ] && [ $bad = 0 ] && echo 1)"
echo "test_syslog_time.sh: $((n-fail)) of $n passed"
[ $fail = 0 ]
