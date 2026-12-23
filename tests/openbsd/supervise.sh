#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
# Supervision of titer under rc.d(8) on OpenBSD (docs/INSTALL.md "OpenBSD", docs/openbsd/STATUS.md), as root:
# the instance titer_svtest (packaging/openbsd/titer.rc linked as /etc/rc.d/titer_svtest) runs the tree's titer and a
# titer-supervise built for it, with an HTTP proxy listener on 127.0.0.1:23128 and a local python3 http.server as the
# upstream. Checked: kill -9 of titer is followed by a new titer within 3 s that serves again; rcctl reload reaches
# titer; rcctl stop and titerctl drain end it for good; a titer.conf refused at a restart ends the supervisor after
# one message, without a loop; the shipped newsyslog.conf(5) line rotates the access log and titer writes the
# new file; a process of another user with the supervisor's command line is not taken for it by rcctl check, start
# and stop. The user _titer must exist (the package makes it). Needs curl and python3.
# Its files are in $D (default /var/titer-svtest), removed at the end with /etc/rc.d/titer_svtest.
# usage: doas sh tests/openbsd/supervise.sh [TREE]   (TREE: the built source tree, default the current directory)
T=$(cd "${1:-.}" && pwd)
D=${SVTEST_DIR:-/var/titer-svtest}
pass=0 fail=0
ok()  { pass=$((pass+1)); echo "PASS $*"; }
bad() { fail=$((fail+1)); echo "FAIL $*"; }
chk() { d=$1; shift; if "$@"; then ok "$d"; else bad "$d"; fi; }
[ "$(id -u)" = 0 ] || { echo "supervise.sh: run as root"; exit 2; }
id _titer >/dev/null 2>&1 || { echo "supervise.sh: the user _titer is missing"; exit 2; }

tpid()   { pgrep -xf "$D/titer -c $D/svtest.conf"; }
spid()   { pgrep -xf "$D/titer-supervise -c $D/svtest.conf"; }
served() { curl -s -m 3 -x http://127.0.0.1:23128 http://127.0.0.1:28080/hello.txt 2>/dev/null | grep -q svtest-ok; }
# waits at most $1 tenths of a second for the command that follows
within() { n=$1; shift; while [ "$n" -gt 0 ]; do "$@" && return 0; sleep 0.1; n=$((n-1)); done; "$@"; }
gone()   { [ -z "$(tpid)" ] && [ -z "$(spid)" ]; }
newpid() { p=$(tpid); [ -n "$p" ] && [ "$p" != "$old" ]; }

cleanup() {
	rcctl stop titer_svtest >/dev/null 2>&1
	pkill -f "http.server 28080" 2>/dev/null
	pkill -U nobody -xf "$D/titer-supervise -c $D/svtest.conf" 2>/dev/null
	rm -f /etc/rc.d/titer_svtest; rm -rf "$D"
}
cleanup
mkdir -p "$D/www" && echo svtest-ok > "$D/www/hello.txt"
install -m 755 "$T/titer" "$D/titer" || exit 2
cc -std=c11 -O2 -DTITER_BIN="\"$D/titer\"" -o "$D/titer-supervise" "$T/src/supervise/titer-supervise.c" || exit 2
sed -e "s,/usr/local/sbin/,$D/,g" -e "s,/etc/titer/,$D/,g" "$T/packaging/openbsd/titer.rc" > "$D/titer.rc"
install -m 555 "$D/titer.rc" /etc/rc.d/titer_svtest
cat > "$D/svtest.conf" <<EOF
listen 127.0.0.1:23128 proxy name=http
rules $D/main.rules
default deny
admin_socket $D/ctl.sock
pid_file $D/titer.pid
error_log stderr
access_log $D/access.log
log_level info
EOF
echo 'client 127.0.0.0/8 -> allow' > "$D/main.rules"
# titer starts as _titer, the default of the rc.d script: its files and the directory belong to that user
chown -R _titer:_titer "$D"
(cd "$D/www" && exec python3 -m http.server 28080 --bind 127.0.0.1 >/dev/null 2>&1) &
sleep 1

rcctl -f start titer_svtest >/dev/null
chk "start: supervisor and titer running" within 30 eval '[ -n "$(spid)" ] && [ -n "$(tpid)" ]'
chk "start: served" within 30 served
chk "start: rcctl check ok" eval "rcctl -f check titer_svtest >/dev/null"
chk "start: titer and the supervisor run as _titer" eval '[ "$(ps -o user= -p "$(tpid)")" = _titer ] && [ "$(ps -o user= -p "$(spid)")" = _titer ]'

old=$(tpid); t0=$(date +%s)
kill -9 "$old"
chk "kill -9: a new titer within 3 s" within 30 newpid
chk "kill -9: served again" within 20 served
echo "     restart after kill -9: $(( $(date +%s) - t0 )) s, pid $old -> $(tpid)"
chk "kill -9: rcctl check ok" eval "rcctl -f check titer_svtest >/dev/null"
chk "kill -9: the supervisor logged the restart" eval 'tail -50 /var/log/daemon | grep -q "titer (pid $old) ended by signal 9; started again in 1 s"'

# titer's stderr reaches syslog through rc.subr's daemon_logger (tag titer_svtest)
reloads() { grep "titer_svtest.*rules reloaded (" /var/log/daemon | wc -l; }
old=$(tpid); n=$(reloads)
rcctl -f reload titer_svtest >/dev/null
chk "reload: SIGHUP reached titer" within 30 eval '[ "$(reloads)" -gt "$n" ]'
chk "reload: the same titer" eval '[ "$(tpid)" = "$old" ]'

# the shipped newsyslog.conf(5) line with the test's paths: the log renamed, SIGHUP to titer's pid_file, a new file
sed -e "s,/var/log/titer/,$D/,g" -e "s,/var/run/titer/,$D/,g" -e "s,reload titer\",reload titer_svtest\"," \
    "$T/packaging/openbsd/newsyslog.conf" > "$D/newsyslog.conf"
newsyslog -F -f "$D/newsyslog.conf"
chk "newsyslog: the log rotated" test -f "$D/access.log.0.gz"
served
chk "newsyslog: titer writes the new file" within 30 test -s "$D/access.log"
chk "newsyslog: the same titer" eval '[ "$(tpid)" = "$old" ]'

rcctl -f stop titer_svtest >/dev/null
chk "stop: supervisor and titer ended" within 30 gone
sleep 2
chk "stop: not started again after 2 s" gone
chk "stop: rcctl check fails" eval '! rcctl -f check titer_svtest >/dev/null'

# another user's process with the supervisor's command line (argv set by execv): rc.subr matched the command line alone
printf '#include <unistd.h>\nint main(void) { for (;;) pause(); }\n' | cc -x c -o "$D/impostor" - || exit 2
chmod 755 "$D/impostor"
su -s /bin/sh nobody -c "exec python3 -c 'import os, sys; os.execv(sys.argv[1], sys.argv[2:])' $D/impostor \
    $D/titer-supervise -c $D/svtest.conf" &
fake() { pgrep -U nobody -xf "$D/titer-supervise -c $D/svtest.conf"; }
within 30 eval '[ -n "$(fake)" ]'
chk "another user's process of that command line: rcctl check fails" eval '! rcctl -f check titer_svtest >/dev/null'
rcctl -f start titer_svtest >/dev/null
chk "... rcctl start starts the supervisor and titer" within 30 eval '[ -n "$(pgrep -U _titer -xf "$D/titer-supervise -c $D/svtest.conf")" ] && [ -n "$(tpid)" ]'
chk "... served" within 30 served
rcctl -f stop titer_svtest >/dev/null
chk "... rcctl stop ends them" within 30 eval '[ -z "$(tpid)" ] && [ -z "$(pgrep -U _titer -xf "$D/titer-supervise -c $D/svtest.conf")" ]'
chk "... and leaves the other user's process alone" eval '[ -n "$(fake)" ]'
pkill -U nobody -xf "$D/titer-supervise -c $D/svtest.conf"
within 30 eval '[ -z "$(fake)" ]'

rcctl -f start titer_svtest >/dev/null
within 30 served
ln -sf titer "$D/titerctl"
"$D/titerctl" -s "$D/ctl.sock" drain 1s >/dev/null
chk "drain: supervisor and titer ended" within 60 gone
sleep 2
chk "drain: not started again after 2 s" gone

rcctl -f start titer_svtest >/dev/null
within 30 served; old=$(tpid); L=$(wc -l < /var/log/daemon)
echo 'no_such_directive yes' >> "$D/svtest.conf"
kill -9 "$old"
chk "bad titer.conf at the restart: supervisor ended" within 50 gone
sleep 2
chk "bad titer.conf: no loop (nothing running 2 s later)" gone
chk "bad titer.conf: reported once" eval '[ "$(tail -n +$((L+1)) /var/log/daemon | grep -c "at its start; not started again")" = 1 ]'
chk "bad titer.conf: titer's own message in the log" eval 'tail -n +$((L+1)) /var/log/daemon | grep -q no_such_directive'

cleanup
echo "supervise: $pass passed, $fail failed"
[ "$fail" = 0 ]
