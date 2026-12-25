#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
# OpenBSD, as root: the steps that the rc.d script of titer runs as the service's user (titer_root_start: `titer -t`
# and `titer system needs-root`; titer_served: the read of the pid_file) through titer system run-as.
# The functions titer_runas, titer_root_start and titer_served are taken from the rc.d script given (default
# packaging/openbsd/titer.rc) and run under a pseudo-terminal of root's with a variable of root's in the
# environment, `titer` being a probe in front of the build given: every process of the service's user they start must
# have no controlling terminal (/dev/tty cannot be opened), another session than root's shell and nothing of root's
# environment, and each step must still do its work (a port below 1024 is told to be absent, the pid file read, a wrong
# titer.conf refused with titer's reason). The user is _titer (the test makes none: the run exits 77 without it).
# usage: doas sh tests/openbsd/test_runas_steps.sh [TITER]   (RC=FILE: the rc.d script of another commit)
# proves: F-PACKAGES
set -u
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
T0=${1:-$ROOT/titer}; case $T0 in /*) ;; *) T0=$PWD/$T0;; esac
RC=${RC:-$ROOT/packaging/openbsd/titer.rc}
[ "$(id -u)" = 0 ] || { echo "SKIP: run as root"; exit 77; }
id _titer > /dev/null 2>&1 || { echo "SKIP: no user _titer"; exit 77; }
[ -x "$T0" ] || { echo "test_runas_steps.sh: no titer at $T0"; exit 2; }
D=$(mktemp -d /var/tmp/titer-runas.XXXXXX) || exit 2
chmod 755 "$D"
trap 'rm -rf "$D"' EXIT
p=0 f=0
ok() { p=$((p + 1)); echo "ok   $*"; }
bad() { f=$((f + 1)); echo "FAIL $*"; }
TU=$(id -u _titer)
mkdir -p "$D/probe" "$D/conf" "$D/run" "$D/bin"
chmod 1777 "$D/probe"
cp "$T0" "$D/bin/titer.real"; chmod 755 "$D/bin/titer.real"
cat > "$D/probe.sh" << EOF
p() {
	s=\$(ps -o sess= -p \$\$ | tr -d ' ')
	if ( : < /dev/tty ) 2> /dev/null; then t=yes; else t=no; fi
	echo "\$1 uid=\$(id -u) sess=\$s tty=\$t secret=\${TITER_ROOT_SECRET:-}" >> $D/probe/log
}
EOF
# the probe in front of titer: titer system run-as (root's) is passed through, every other call is recorded as run
cat > "$D/bin/titer" << EOF
#!/bin/sh
if [ "\$1 \$2" = "system run-as" ]; then exec $D/bin/titer.real "\$@"; fi
. $D/probe.sh
p titer
exec $D/bin/titer.real "\$@"
EOF
chmod 755 "$D/bin/titer"
printf 'listen 127.0.0.1:18443 sni\npid_file %s/run/titer.pid\n' "$D" > "$D/conf/titer.conf"
printf 'listen 127.0.0.1:18443 sni\nno_such_directive 1\n' > "$D/conf/bad.conf"
printf 'listen 127.0.0.1:443 sni\nuser _titer\n' > "$D/conf/low.conf"
chmod 644 "$D/conf"/*; chown _titer "$D/run"; echo 4242 > "$D/run/titer.pid"; chown _titer "$D/run/titer.pid"
sed -n '/^titer_runas()/,/^}/p; /^titer_root_start()/,/^}/p; /^titer_served()/,/^}/p' "$RC" > "$D/fns.sh"
grep -q '^titer_root_start()' "$D/fns.sh" && grep -q '^titer_served()' "$D/fns.sh" || { echo "FAIL: the functions are not in $RC"; exit 1; }
cat > "$D/run.sh" << EOF
export TITER_ROOT_SECRET=root-only-value
ps -o sess= -p \$\$ | tr -d ' ' > $D/probe/rootsid
( : < /dev/tty ) 2> /dev/null && echo yes > $D/probe/roottty
. $D/fns.sh
titer=$D/bin/titer daemon_user=_titer _name=titer _titer_svc=titer
_titer_conf=$D/conf/titer.conf
titer_root_start; echo \$? > $D/probe/rs.rc
titer_served > $D/probe/served.out 2>&1
_titer_conf=$D/conf/bad.conf
titer_runas 300 /dev/null \${titer} -t -c \${_titer_conf} > /dev/null 2> $D/probe/bad.err; echo \$? > $D/probe/bad.rc
_titer_conf=$D/conf/low.conf daemon_user=_titer
titer_root_start; echo \$? > $D/probe/low.rc; echo "\$daemon_user \$_titer_env" > $D/probe/low.state
EOF
: > "$D/probe/log"; chmod 666 "$D/probe/log"
# a pseudo-terminal of root's as controlling terminal of the shell (script(1) wants a terminal on its own standard input)
python3 -c 'import os, pty, sys
pid, fd = pty.fork()
if pid == 0:
    os.execvp("sh", ["sh", sys.argv[1]])
out = b""
while True:
    try:
        d = os.read(fd, 4096)
    except OSError:
        break
    if not d:
        break
    out += d
os.waitpid(pid, 0)
open(sys.argv[2], "wb").write(out)' "$D/run.sh" "$D/probe/script.out" > /dev/null 2>&1
rootsid=$(cat "$D/probe/rootsid" 2> /dev/null)
[ -s "$D/probe/roottty" ] && ok "the steps ran with a controlling terminal of root's (a pseudo-terminal, session $rootsid)" ||
	bad "no pseudo-terminal for the test: $(sed -n 1,3p "$D/probe/script.out" | cut -c1-300)"
[ "$(cat "$D/probe/rs.rc" 2> /dev/null)" = 0 ] && [ "$(cat "$D/probe/served.out" 2> /dev/null)" = 4242 ] &&
	ok "titer_root_start (no port below 1024: exit 0) and titer_served (the pid 4242 of the pid_file)" ||
	bad "titer_root_start exit '$(cat "$D/probe/rs.rc" 2> /dev/null)', titer_served '$(sed -n 1,3p "$D/probe/served.out" | cut -c1-100 2> /dev/null)'"
[ "$(cat "$D/probe/bad.rc" 2> /dev/null)" != 0 ] && grep -q no_such_directive "$D/probe/bad.err" &&
	ok "titer -t as _titer: a wrong titer.conf refused with titer's reason" ||
	bad "titer -t on a wrong titer.conf: exit '$(cat "$D/probe/bad.rc" 2> /dev/null)', '$(sed -n 1,3p "$D/probe/bad.err" | cut -c1-200 2> /dev/null)'"
[ "$(cat "$D/probe/low.rc" 2> /dev/null)" = 0 ] && [ "$(cat "$D/probe/low.state" 2> /dev/null)" = "root TITER_SERVICE_USER=titer " ] &&
	ok "titer system needs-root as _titer on a port below 1024 (and 'user _titer'): the supervisor to start as root with TITER_SERVICE_USER" ||
	bad "titer_root_start on a port below 1024: exit '$(cat "$D/probe/low.rc" 2> /dev/null)', '$(cat "$D/probe/low.state" 2> /dev/null)'"
grep -q "^titer uid=$TU " "$D/probe/log" && ok "the steps ran as the service's user (uid $TU)" ||
	bad "no step of the service's user recorded: $(sed -n 1,3p "$D/probe/log" | cut -c1-300)"
tty=$(grep -c ' tty=yes ' "$D/probe/log") sess=$(grep -c " sess=$rootsid " "$D/probe/log") env=$(grep -c 'secret=root-only-value' "$D/probe/log")
[ "$tty" = 0 ] && ok "no process of the service's user had a controlling terminal" || bad "$tty processes of the service's user had root's terminal"
[ "$sess" = 0 ] && ok "no process of the service's user in root's session" || bad "$sess processes of the service's user in root's session"
[ "$env" = 0 ] && ok "no process of the service's user had root's environment" || bad "$env processes of the service's user had root's environment"
echo "test_runas_steps.sh: $p passed, $f failed"
[ $f = 0 ]
