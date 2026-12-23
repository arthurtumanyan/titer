#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
# The signals of the FreeBSD rc script (packaging/freebsd/titer.rc: titer_supervisor, titer_signal, titer_reload,
# titer_upgrade) and the pid files of the rc scripts of titer-monitoring, checked on any machine with a POSIX shell:
# the functions are taken from the script unchanged and run with kill, check_pidfile and pgrep replaced by stand-ins
# that record their calls. root runs these functions and must signal nothing it did not find itself: a pid file or a
# pid in text that titer_user wrote (-1 for every process, "1 2", the pid of another program) never reaches kill.
# Cases: what check_pidfile (the daemon(8) of root's pid file) and pgrep (the titer-supervise children of that
# daemon) answer, with a child.pid of the former layout (/var/run/titer, titer_user's) holding a hostile value:
# nothing is signalled unless one decimal pid of a titer-supervise is found, and then exactly one kill of it. The
# rc scripts of titer-monitoring have no reload and no signal of their own (rc.subr stops them by their pid file):
# their pid files must lie in /var/run itself, which only root writes, and the scripts read no pid from a file.
#   packaging/test-freebsd-rc-signal.sh [titer.rc [monitoring-directory]]
# proves: F-SYSCHANGE
set -u
ROOT=$(cd "$(dirname "$0")/.." && pwd)
RC=${1:-$ROOT/packaging/freebsd/titer.rc}
MON=${2:-$ROOT/packaging/freebsd/monitoring}
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
n=0 fail=0
t_ok() { n=$((n + 1)); echo "ok   $*"; }
t_bad() { n=$((n + 1)); echo "FAIL $*"; fail=$((fail + 1)); }
KLOG=$T/kill.log PGLOG=$T/pgrep.log

# the functions as the script has them, with what rc.subr and the system provide replaced
for f in titer_supervisor titer_signal titer_reload titer_upgrade; do
	eval "$(sed -n "/^$f()/,/^}/p" "$RC")"
done
command -v titer_reload > /dev/null || { echo "FAIL: titer_reload not found in $RC"; exit 1; }
name=titer tag=titer pidfile=$T/titer.pid procname=/usr/sbin/daemon titer_bin=true titer_config=$T/titer.conf
titer_as=titer childpid=$T/child.pid rundir=$T
titer_configtest() { return 0; }
titer_logged() { return 0; }
titer_served() { return 0; }
check_pidfile() { printf '%s' "$CP_OUT"; }
pgrep() { echo "$*" >> "$PGLOG"; printf '%b' "$PG_OUT"; }
kill() { echo "$*" >> "$KLOG"; }

# run FN with the stand-ins answering CP_OUT and PG_OUT, a child.pid holding CHILD (the layout of 2b565aa0, where
# titer_reload read it as root); the kill and pgrep calls are in $KLOG and $PGLOG
run() {
	fn=$1 CP_OUT=$2 PG_OUT=$3
	: > "$KLOG"; : > "$PGLOG"
	if [ -n "${CHILD+x}" ]; then printf '%s\n' "$CHILD" > "$childpid"; else rm -f "$childpid"; fi
	$fn > /dev/null 2>&1
}
signal_of() { case $1 in titer_reload) echo HUP ;; titer_upgrade) echo USR2 ;; esac; }
no_kill() {	# label fn cp pg
	run "$2" "$3" "$4"
	if [ ! -s "$KLOG" ]; then t_ok "$1: $2 signals nothing"; else t_bad "$1: $2 called kill: $(tr '\n' ';' < "$KLOG")"; fi
}

for fn in titer_reload titer_upgrade; do
	s=$(signal_of $fn)
	CHILD=-1
	no_kill "pid -1 found as the supervisor" $fn 100 '-1\n'
	CHILD='1 2'
	no_kill "two pids on a line" $fn 100 '1 2\n'
	CHILD=4242
	no_kill "two supervisors" $fn 100 '100\n200\n'
	no_kill "a number with a letter" $fn 100 '200x\n'
	no_kill "no titer-supervise (child.pid names another program's pid)" $fn 100 ''
	no_kill "no daemon(8) of the pid file" $fn '' '200\n'
	run $fn '' '200\n'
	if [ ! -s "$PGLOG" ]; then t_ok "... and pgrep is not asked: $fn"; else t_bad "... pgrep asked without a daemon: $fn"; fi
	CHILD=-1
	no_kill "daemon pid -1 from the pid file check" $fn -1 '200\n'
	no_kill "daemon pids \"1 2\"" $fn '1 2' '200\n'
	run $fn '-1' '200\n'
	if [ ! -s "$PGLOG" ]; then t_ok "... and pgrep is not asked: $fn"; else t_bad "... pgrep asked with a pid that is no number: $fn"; fi
	# one titer-supervise: exactly one signal, to it, whatever child.pid holds
	CHILD=-1
	run $fn 100 '200\n'
	if [ "$(cat "$KLOG")" = "-$s 200" ]; then t_ok "one titer-supervise (pid 200), child.pid -1: exactly one kill -$s 200"
	else t_bad "one titer-supervise: kill calls: $(tr '\n' ';' < "$KLOG")"; fi
	if [ -s "$PGLOG" ] && [ -z "$(grep -vx -e '-P 100 -x titer-supervise' "$PGLOG")" ]; then
		t_ok "... found among the children of the daemon(8) 100 by name: $fn"
	else t_bad "... pgrep asked: $(tr '\n' ';' < "$PGLOG")"; fi
	unset CHILD
	run $fn 100 '200\n'
	[ "$(cat "$KLOG")" = "-$s 200" ] && t_ok "... also without a child.pid: $fn" || t_bad "... without a child.pid: $(tr '\n' ';' < "$KLOG")"
done

# the pid files of the rc scripts: in /var/run, which only root writes; no pid read from a file in the script
if grep -Eq '^pidfile=/var/run/[A-Za-z0-9_.${}-]+\.pid$' "$RC" && ! grep -Eq '\$\(cat |childpid| -p \$' "$RC"; then
	t_ok "titer.rc: the pid file in /var/run itself, no pid read from a file, no child pid file"
else t_bad "titer.rc: a pid file in a directory of titer_user, or a pid read from a file"; fi
for f in "$MON"/*.rc; do
	[ -e "$f" ] || { t_bad "no rc script in $MON"; break; }
	b=$(basename "$f")
	if grep -Eq '^pidfile=/var/run/[A-Za-z0-9_.-]+\.pid$' "$f" && grep -q 'command=/usr/sbin/daemon' "$f" &&
	   grep -q 'procname=/usr/sbin/daemon' "$f" && grep -Eq 'command_args="[^"]* -u \$\{[a-z_]+\} -P \$\{pidfile\} ' "$f" &&
	   ! grep -Eq '\$\(cat |kill |rundir' "$f"; then
		t_ok "$b: pid file in /var/run, daemon(8) as root (-u), no kill, no pid read from a file"
	else t_bad "$b: pid file in a directory of the service's user, or daemon(8) not as root, or a pid read from a file"; fi
done
echo "test-freebsd-rc-signal: $((n - fail))/$n checks passed"
[ $fail = 0 ]
