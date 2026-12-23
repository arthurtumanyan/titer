#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
# FreeBSD, as root: the rc(8) script of the tree (packaging/freebsd/titer.rc) starts titer as root when titer.conf has
# a listener on a port below 1024 and `user` (titer system needs-root, read as titer_user), with
# TITER_SERVICE_USER=titer_user, and titer is titer_user for good while a helper of root's binds the port. The tree's
# titer and a titer-supervise built for it are copied to a directory of root's, the script's paths pointed there, and
# the profile rstest (/usr/local/etc/titer/rstest.conf, /var/run/titer-rstest.pid) is used; the service titer itself
# is left alone. Checked: the root start and the user titer ends as, the helper gone after the binds, the port
# served, reload and upgrade, /dev/pf held by titer for a transparent listener (the new titer started by the root supervisor binds nothing and serves), stop; a
# titer.conf whose user is not titer_user is refused by titer; a port below 1024 without user is refused by the
# script with the reason; a port of 1024 or above starts as titer_user as before; a process of titer_user's named
# titer-supervise is never taken for the service's. (titer_user=root, set by hand, reads titer.conf as root: the
# package's directory, titer_user's, is not read then; that path is the one of before and not run here.)
#   doas sh tests/freebsd/test_rcd_rootstart.sh [TITER [TITER_SUPERVISE_SOURCE_TREE]]
set -u
[ "$(id -u)" = 0 ] || { echo "test_rcd_rootstart.sh: run as root"; exit 77; }
T=${1:-./titer}; case $T in /*) ;; *) T=$PWD/$T;; esac
TREE=${2:-$PWD}
U=titer
D=/var/tmp/titer-rootstart
C=/usr/local/etc/titer/rstest.conf
P=/var/run/titer-rstest.pid
pass=0 fail=0
ck() { if [ "$2" = 1 ]; then pass=$((pass+1)); echo "ok   $1"; else fail=$((fail+1)); echo "FAIL $1"; fi; }
cleanup() {
    [ -x $D/rc ] && sh $D/rc onestop rstest >/dev/null 2>&1
    [ -s $D/decoy.pid ] && kill $(cat $D/decoy.pid) 2>/dev/null
    [ -s $D/web.pid ] && kill $(cat $D/web.pid) 2>/dev/null
    rm -rf $D $C /var/run/titer/rstest.pid
}
trap cleanup EXIT
rm -rf $D; install -d -o root -g wheel -m 755 $D $D/bin $D/decoy
install -o root -g wheel -m 555 $T $D/bin/titer
cc -std=c11 -O2 -DTITER_BIN="\"$D/bin/titer\"" -o $D/bin/titer-supervise $TREE/src/supervise/titer-supervise.c || exit 1
chown root:wheel $D/bin/titer-supervise; chmod 555 $D/bin/titer-supervise
sed -e "s|^titer_bin=.*|titer_bin=$D/bin/titer|" -e "s|^sup_bin=.*|sup_bin=$D/bin/titer-supervise|" \
    $TREE/packaging/freebsd/titer.rc > $D/rc
chmod 555 $D/rc
/usr/local/bin/python3 -m http.server -b 127.0.0.1 28082 -d $D >/dev/null 2>&1 & echo $! > $D/web.pid
echo rootstart-ok > $D/hello.txt
conf() {    # LISTEN [USER]
    { echo "listen $1 proxy"; [ -n "${2:-}" ] && echo "user $2"; echo "pid_file /var/run/titer/rstest.pid"
      echo "default allow"; echo "error_log stderr"; } > $C
    chown $U:$U $C; chmod 644 $C      # the package gives the directory to titer_user: a file of its owner
}
rc() { env -i HOME=/ PATH=/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin ${RCENV:-} sh $D/rc "$@" rstest; }
daemonpid() { [ -f $P ] && cat $P; }
spid() { d=$(daemonpid); [ -n "$d" ] && pgrep -P "$d" -x titer-supervise; }
tpid() { s=$(spid); [ -n "$s" ] || return 1; l=$(pgrep -d, -P "$s" -x titer-supervise); pgrep -P "$s${l:+,$l}" -f "^$D/bin/titer -c $C\$"; }
owner() { ps -o user= -p "$1" 2>/dev/null | tr -d ' '; }
ids() { ps -o ruid= -o uid= -o svuid= -p "$1" 2>/dev/null | tr -s ' ' | sed 's/^ //; s/ $//'; }
served() { curl -s -m 3 -x "http://$1" http://127.0.0.1:28082/hello.txt 2>/dev/null | grep -q rootstart-ok; }
within() { n=$1; shift; while [ "$n" -gt 0 ]; do "$@" && return 0; sleep 0.1; n=$((n-1)); done; "$@"; }
uid=$(id -u $U)
i=0; until curl -s -m 1 http://127.0.0.1:28082/hello.txt >/dev/null || [ $i -ge 30 ]; do i=$((i+1)); sleep 0.1; done

# a port below 1024 with user titer
conf 127.0.0.1:799 $U
su -m $U -c "$D/bin/titer system needs-root -c $C" >/dev/null 2>&1; r=$?
ck "titer system needs-root, as $U: 0 for a port below 1024 with user ($r)" "$([ $r = 0 ] && echo 1)"
out=$(rc start 2>&1); r=$?
within 50 tpid >/dev/null
s=$(spid); t=$(tpid)
ck "the start: titer-supervise runs as root under daemon(8) ($r, $(owner "$s"))" "$([ $r = 0 ] && [ "$(owner "$s")" = root ] && echo 1)"
ck "titer is $U for good: real, effective and saved uid $uid ($(ids "$t"))" "$([ -n "$t" ] && [ "$(ids "$t")" = "$uid $uid $uid" ] && echo 1)"
ck "titer has TITER_SERVICE_USER=$U from the script" "$(procstat -e "$t" 2>/dev/null | grep -q "TITER_SERVICE_USER=$U" && echo 1)"
ck "the helper of root's is gone after the binds (no process of root's under the supervisor but titer-supervise)" \
    "$([ -z "$(pgrep -U 0 -f "^$D/bin/titer " )" ] && echo 1)"
ck "titer serves on 127.0.0.1:799" "$(within 30 served 127.0.0.1:799 && echo 1)"
ck "the socket on port 799 is $U's titer's" "$(sockstat -4 -l -p 799 | awk 'NR > 1 { print $1, $3 }' | grep -q "^$U $t$" && echo 1)"
rc reload >/dev/null 2>&1
ck "reload: the same titer serves" "$(sleep 1; [ "$(tpid)" = "$t" ] && served 127.0.0.1:799 && echo 1)"
out=$(rc upgrade 2>&1); r=$?
t2=$(tpid | grep -vx "$t" | tail -n 1)
ck "upgrade: a new titer of the root supervisor takes over, as $U, and serves ($r: $(printf '%s' "$out" | tail -1 | cut -c1-60))" \
    "$([ $r = 0 ] && [ -n "$t2" ] && [ "$t2" != "$t" ] && [ "$(ids "$t2")" = "$uid $uid $uid" ] && served 127.0.0.1:799 && echo 1)"
# a process of titer's user named titer-supervise: status and stop never take it for the service's
cp /bin/sleep $D/decoy/titer-supervise
su -m $U -c "$D/decoy/titer-supervise 120" >/dev/null 2>&1 & echo $! > $D/decoy.pid
sleep 0.5
dp=$(pgrep -U $U -f "^$D/decoy/titer-supervise 120\$")
rc stop >/dev/null 2>&1
ck "stop ends daemon(8), the supervisor and titer, and removes the pid file" "$(within 50 sh -c "[ ! -f $P ] && ! pgrep -f '^$D/bin/titer -c $C\$' >/dev/null" && echo 1)"
ck "... and leaves the process of $U's named titer-supervise ($dp)" "$([ -n "$dp" ] && kill -0 "$dp" 2>/dev/null && echo 1)"
st=$(rc status 2>&1); r=$?
ck "status: not running, the process of $U's not taken for the service's ($r)" "$([ $r != 0 ] && printf '%s' "$st" | grep -q 'is not running' && echo 1)"
kill "$dp" 2>/dev/null

# a transparent listener: /dev/pf (root's) is opened before the switch, for the original destinations of rdr-to
{ echo "listen 127.0.0.1:799 transparent"; echo "user $U"; echo "pid_file /var/run/titer/rstest.pid"
  echo "default allow"; echo "error_log stderr"; } > $C; chown $U:$U $C
n0=$(grep -c "original destinations of pf rdr-to are not readable" /var/log/messages)
rc start >/dev/null 2>&1
within 50 tpid >/dev/null
t=$(tpid)
ck "a transparent listener under the root start: titer, as $U, holds /dev/pf and logs no warning about it" \
    "$([ -n "$t" ] && procstat -f "$t" 2>/dev/null | grep -q ' /dev/pf *$' && sleep 1 && [ "$(grep -c "original destinations of pf rdr-to are not readable" /var/log/messages)" = "$n0" ] && echo 1)"
rc stop >/dev/null 2>&1

# titer.conf's user is not titer_user: titer, started as root, refuses
conf 127.0.0.1:799 nobody
rc start >/dev/null 2>&1
sleep 2
ck "user nobody while titer_user is $U: titer refuses to start, nothing serves" "$(! served 127.0.0.1:799 && [ -z "$(pgrep -f "^$D/bin/titer -c $C\$")" ] && echo 1)"
rc stop >/dev/null 2>&1

# a port below 1024 without user: refused by the script, with the reason
conf 127.0.0.1:799
out=$(rc start 2>&1); r=$?
ck "a port below 1024 without user: the start is refused with titer's reason ($r: $(printf '%s' "$out" | head -1 | cut -c1-70))" \
    "$([ $r != 0 ] && [ -n "$out" ] && [ ! -f $P ] && echo 1)"

# a port of 1024 or above: as titer_user, as before
conf 127.0.0.1:23799 $U
su -m $U -c "$D/bin/titer system needs-root -c $C" >/dev/null 2>&1; r=$?
rc start >/dev/null 2>&1
within 50 tpid >/dev/null
s=$(spid); t=$(tpid)
ck "a port of 1024 or above: needs-root 1, titer-supervise runs as $U ($r, $(owner "$s"))" "$([ $r = 1 ] && [ "$(owner "$s")" = $U ] && within 30 served 127.0.0.1:23799 && echo 1)"
ck "... without TITER_SERVICE_USER" "$(! procstat -e "$t" 2>/dev/null | grep -q TITER_SERVICE_USER && echo 1)"
rc stop >/dev/null 2>&1

echo "test_rcd_rootstart: $pass passed, $fail failed"
[ $fail = 0 ]
