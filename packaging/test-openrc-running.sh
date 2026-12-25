#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
# Which processes the OpenRC script counts as a titer of its titer.conf (conf_running in packaging/openrc/titer.initd),
# checked on this machine with the script's functions unchanged: while one runs, the script's stop and failed start
# keep the system changes of titer system apply (titer(8) "SYSTEM CHANGES"). Only a process that runs the script's
# $command, with the real uid of root or of TITER_USER, counts; a command line written to look like titer's, or
# $command run by another user (checked when run as root), does not. $command here is a stand-in (below) that
# "-c 1" keeps waiting on a pipe, so that no titer has to start; TITER_CONF is "1".
#   packaging/test-openrc-running.sh [titer.initd]      (exit 77: no /proc, no python3, or no stand-in)
# proves: F-SYSCHANGE
set -u
ROOT=$(cd "$(dirname "$0")/.." && pwd)
INITD=$(realpath "${1:-$ROOT/packaging/openrc/titer.initd}")
[ -r /proc/self/status ] && command -v python3 > /dev/null 2>&1 || { echo "test-openrc-running: skipped (no /proc or python3)"; exit 77; }
# as root of a user namespace with subordinate uids, so that a process of another user (65534) can be made; without
# them that check is left out with a note
if [ "$(id -u)" != 0 ] && [ -z "${TITER_OPENRC_NS:-}" ] && unshare -r --map-auto true 2> /dev/null; then
	TITER_OPENRC_NS=1 exec unshare -r --map-auto "$0" "$INITD"
fi
T=$(mktemp -d)
trap 'exec 3>&-; kill $(jobs -p) 2> /dev/null; rm -rf "$T"' EXIT
chmod 755 "$T"
# a stand-in that "-c 1" keeps waiting on a pipe under another name: a copy of head(1) where the copy runs under that
# name; a multi-call coreutils or busybox (one binary that takes the program from its name: Ubuntu 26.04, Alpine)
# does not, and a stand-in of a few lines is compiled with the C compiler of the tests instead
stub() {
	cp -L "$(command -v head)" "$1" && "$1" -c 1 < /dev/null > /dev/null 2>&1 && return 0
	printf '#include <unistd.h>\nint main(void) { char c; return read(0, &c, 1) < 0; }\n' > "$T/stub.c" \
		&& "${CC:-cc}" -o "$1" "$T/stub.c" 2> /dev/null && "$1" -c 1 < /dev/null
}
stub "$T/titer" || { echo "test-openrc-running: skipped (no head(1) that runs under another name, no C compiler)"; exit 77; }
stub "$T/other" || { echo "FAIL: the stand-in of another program was not made"; exit 1; }
mkfifo "$T/in"
exec 3<> "$T/in"                                    # held open: head -c 1 waits on it

# the script's functions, as OpenRC sets their variables
command=$T/titer
TITER_CONF=1
TITER_USER=$(id -un)
pidfile=$T/titer.pid
eval "$(sed -n '/^titer_proc() {/,/^}/p; /^conf_running() {/,/^}/p' "$INITD")"
command -v conf_running > /dev/null || { echo "FAIL: conf_running not found in $INITD"; exit 1; }

n=0 fail=0
t_ok() { n=$((n + 1)); echo "ok   $*"; }
t_bad() { n=$((n + 1)); echo "FAIL $*"; fail=$((fail + 1)); }
runs() { if conf_running 2> /dev/null; then t_ok "$1: counted"; else t_bad "$1: not counted"; fi; }
not_runs() { if conf_running 2> /dev/null; then t_bad "$1: counted"; else t_ok "$1: not counted"; fi; }
# the process of the last background command, once its command line starts with $command (it has made its exec;
# bounded: 5 s); ended by gone
started() {
	P=$! i=0
	until case $(tr '\0' ' ' < "/proc/$P/cmdline" 2> /dev/null) in "$command "*) true ;; *) false ;; esac; do
		i=$((i + 1)); [ $i -lt 50 ] || break; sleep 0.1
	done
}
gone() { kill "$P" 2> /dev/null; wait "$P" 2> /dev/null; rm -f "$pidfile"; }
# a process of another program whose command line is "$command -c 1" (argv[0] chosen at exec)
spoof() { python3 -I -c 'import os, sys; os.execv(sys.argv[1], sys.argv[2:])' "$T/other" "$command" -c 1 <&3 & started; }

not_runs "nothing running"

spoof
not_runs "a process of another program with the command line \"$command -c 1\""
echo "$P" > "$pidfile"
not_runs "... and named by the pid file"
gone

"$command" -c 1 <&3 & started
runs "\$command -c \$TITER_CONF"
gone

"$command" -c 1 - <&3 & started
not_runs "\$command with another command line, no pid file"
echo "$P" > "$pidfile"
runs "... named by the pid file"
cp "$command" "$T/titer.new" && mv "$T/titer.new" "$command"
runs "... its binary replaced (/proc/PID/exe \"\$command (deleted)\")"
gone

if [ "$(id -u)" = 0 ] && [ "$TITER_USER" != nobody ] && command -v setpriv > /dev/null 2>&1; then
	setpriv --reuid=65534 --regid=65534 --clear-groups "$command" -c 1 <&3 & started
	not_runs "\$command -c \$TITER_CONF run by uid 65534"
	echo "$P" > "$pidfile"
	not_runs "... and named by the pid file"
	gone
else
	echo "note: not root (or no setpriv): \$command run by another user not checked"
fi
echo "test-openrc-running: $((n - fail))/$n checks passed"
[ $fail = 0 ]
