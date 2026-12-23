#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
# FreeBSD, as root: no way back to root and no new privileges for the programs titer or its processes start
# (titer.conf(5) user, seccomp). titer started as root with `user titer`, in capability mode and with `seccomp no`:
# effective, real and saved uid and gid and the groups are titer's (procstat -s), and the kernel's no-new-privileges
# flag (procctl(2) PROC_NO_NEW_PRIVS_CTL, read by proccontrol(1)) is set on titer and on its sandbox helper; titer
# started as root without `user` has the flag too. The flag is what keeps an exec from gaining the privileges of a
# set-user-ID or set-group-ID program; the check that it holds runs proccontrol's own exec of a set-user-ID copy of
# id(1) under the flag, as titer's user.
#   tests/freebsd/test_nopriv.sh [TITER]
set -u
T=${1:-./titer}; case $T in /*) ;; *) T=$PWD/$T;; esac
[ "$(id -u)" = 0 ] || { echo "SKIP: run as root"; exit 77; }
id titer > /dev/null 2>&1 || { echo "SKIP: no user titer"; exit 77; }
D=/var/run/titer-nopriv; rm -rf $D; mkdir -p $D/run; chmod 755 $D; chown titer:titer $D/run
PORT=18993
fail=0
ck() { if [ "$2" = 1 ]; then echo "ok   $1"; else echo "FAIL $1"; fail=1; fi; }
cleanup() { [ -n "${PID:-}" ] && kill "$PID" 2>/dev/null; rm -rf $D; }
trap cleanup EXIT
wait_for() { n=0; while [ $n -lt "$2" ]; do eval "$1" && return 0; sleep 0.1; n=$((n + 1)); done; return 1; }
nnp() { proccontrol -m nonewprivs -q -p "$1" 2>&1; }
TU=$(id -u titer); TG=$(id -g titer)

# the flag itself: a set-user-ID root copy of id(1) gives euid 0 to titer's user without it, not with it
install -o root -g wheel -m 4755 /usr/bin/id $D/suid-id
ck "without the flag a set-user-ID program runs as root for titer's user (the control)" \
   "$([ "$(su -m titer -c "$D/suid-id -u")" = 0 ] && echo 1)"
ck "with the flag it runs as titer's user ($(su -m titer -c "proccontrol -m nonewprivs -s enable $D/suid-id -u"))" \
   "$([ "$(su -m titer -c "proccontrol -m nonewprivs -s enable $D/suid-id -u")" = "$TU" ] && echo 1)"

run() {     # $1: the lines added to titer.conf, $2: what it is, $3: the user titer runs as
cat > $D/titer.conf <<C
listen 127.0.0.1:$PORT proxy name=p
default allow
admin_socket $D/run/titer.sock
pid_file $D/run/titer.pid
error_log stderr
$1
C
chmod 644 $D/titer.conf
rm -f $D/run/titer.pid
$T -c $D/titer.conf 2> $D/start.err &
wait_for "[ -S $D/run/titer.sock ] && [ -s $D/run/titer.pid ]" 100
PID=$(cat $D/run/titer.pid 2>/dev/null)
echo "-- $2"
ck "titer runs (pid ${PID:-none})" "$([ -n "$PID" ] && kill -0 "$PID" 2>/dev/null && echo 1)"
if [ "$3" = titer ]; then
    # procstat -s: PID COMM EUID RUID SVUID EGID RGID SVGID UMASK FLAGS GROUPS
    ids=$(procstat -s "${PID:-0}" 2>/dev/null | awk 'NR==2 {print $3, $4, $5, $6, $7, $8}')
    grp=$(procstat -s "${PID:-0}" 2>/dev/null | awk 'NR==2 {print $11}')
    ck "effective, real and saved uid and gid titer's ($ids), groups titer's only ($grp)" \
       "$([ "$ids" = "$TU $TU $TU $TG $TG $TG" ] && [ -z "$(echo "$grp" | tr ',' '\n' | grep -vx "$TG")" ] && echo 1)"
    ck "the start said the switch" "$(grep -q "running as user titer (uid $TU" $D/start.err && echo 1)"
fi
ck "no new privileges for the programs it starts: $(nnp "${PID:-0}")" \
   "$([ "$(nnp "${PID:-0}")" = enabled ] && echo 1)"
H=$(pgrep -P "${PID:-0}" 2>/dev/null | head -1)
if [ -n "$H" ]; then
    ck "its sandbox helper (pid $H) too: $(nnp "$H"), uid $(ps -o uid= -p "$H" | tr -d ' ')" \
       "$([ "$(nnp "$H")" = enabled ] && [ "$(ps -o uid= -p "$H" | tr -d ' ')" = "$(id -u "$3")" ] && echo 1)"
fi
kill "$PID" 2>/dev/null
wait_for "! kill -0 ${PID:-0} 2>/dev/null" 100
PID=
[ $fail = 0 ] || tail -5 $D/start.err
}
run "user titer" "user titer, capability mode (seccomp yes, the default)" titer
ck "... in capability mode the sandbox helper was there" "$(grep -q "capability mode (Capsicum)" $D/start.err && echo 1)"
run "user titer
seccomp no" "user titer, seccomp no" titer
run "" "no user: titer stays root" root
[ $fail = 0 ] || exit 1
echo "all passed"
