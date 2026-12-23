#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
# FreeBSD, as root: titer started as root with `user titer` (titer.conf(5) user) binds a port below 1024 and serves it
# as titer's user, and the files it makes have the owners and modes of titer.conf(5): the admin_socket titer's
# (0600) in a directory of root's and in one of titer alone (/var/run/titer of rc.d, bound as titer), the pid file and the missing directories of the access log made by root for the user (0644, 0750), the access
# log titer's (0640).
#   tests/freebsd/test_privfiles.sh [TITER]
set -u
T=${1:-./titer}; case $T in /*) ;; *) T=$PWD/$T;; esac
[ "$(id -u)" = 0 ] || { echo "SKIP: run as root"; exit 77; }
id titer > /dev/null 2>&1 || { echo "SKIP: no user titer"; exit 77; }
D=/var/run/titer-privfiles; rm -rf $D; mkdir -p $D/run $D/lic $D/www; chmod 755 $D $D/www; chown titer:titer $D/run
chown titer:titer $D/lic; chmod 700 $D/lic
PORT=85; OPORT=18991
fail=0
ck() { if [ "$2" = 1 ]; then echo "ok   $1"; else echo "FAIL $1"; fail=1; fi; }
cleanup() { [ -s $D/run/titer.pid ] && kill "$(cat $D/run/titer.pid)" 2>/dev/null
            [ -n "${OP:-}" ] && kill "$OP" 2>/dev/null; rm -rf $D; }
trap cleanup EXIT
wait_for() { n=0; while [ $n -lt "$2" ]; do eval "$1" && return 0; sleep 0.1; n=$((n + 1)); done; return 1; }
st() { stat -f '%Su:%Sg %Lp' "$1" 2>/dev/null; }
echo "hello-privfiles" > $D/www/index.html
(cd $D/www && exec daemon -f -u nobody python3 -m http.server -b 127.0.0.1 $OPORT) &
wait_for "nc -z 127.0.0.1 $OPORT 2>/dev/null" 50
OP=$(sockstat -4l -p $OPORT | awk 'NR>1 {print $3; exit}')
LIC=
run() {     # $1: the directory of the admin socket, $2: what it is
cat > $D/titer.conf <<C
listen 127.0.0.1:$PORT proxy name=p
default allow
user titer
admin_socket $1/titer.sock
pid_file $D/run/titer.pid
access_log $D/logs/new/access.log
error_log stderr
$LIC
C
chmod 644 $D/titer.conf
rm -rf $D/logs $D/run/titer.pid $D/lic/licence.state
$T -c $D/titer.conf 2> $D/start.err &
wait_for "[ -S $1/titer.sock ] && [ -s $D/run/titer.pid ]" 100
PID=$(cat $D/run/titer.pid 2>/dev/null)
echo "-- the admin socket in $2"
ck "titer started as root runs as titer ($(ps -o user= -p "${PID:-0}" 2>/dev/null))" \
   "$([ -n "$PID" ] && [ "$(ps -o user= -p "$PID" | tr -d ' ')" = titer ] && echo 1)"
got=$(curl -s -m 5 -x http://127.0.0.1:$PORT http://127.0.0.1:$OPORT/index.html)
ck "port $PORT (below 1024) bound as root and served as titer" "$([ "$got" = hello-privfiles ] && echo 1)"
ck "admin_socket titer's, 0600 ($(st $1/titer.sock))" "$([ "$(st $1/titer.sock)" = "titer:titer 600" ] && echo 1)"
ck "pid file titer's, 0644 ($(st $D/run/titer.pid))" "$(st $D/run/titer.pid | grep -q '^titer:[a-z]* 644$' && echo 1)"
ck "access_log's missing directories made for titer, 0750 ($(st $D/logs/new))" \
   "$(st $D/logs | grep -q '^titer:[a-z]* 750$' && st $D/logs/new | grep -q '^titer:[a-z]* 750$' && echo 1)"
wait_for "[ -s $D/logs/new/access.log ]" 50
ck "access_log titer's, 0640 ($(st $D/logs/new/access.log))" \
   "$(st $D/logs/new/access.log | grep -q '^titer:[a-z]* 640$' && echo 1)"
ck "titerctl over the socket as root" "$($T ctl -s $1/titer.sock stats > /dev/null 2>&1 && echo 1)"
[ -n "$PID" ] && kill "$PID" 2>/dev/null
wait_for "! kill -0 ${PID:-0} 2>/dev/null" 100
[ $fail = 0 ] || cat $D/start.err 2>/dev/null | tail -5
}
mkdir -m 755 $D/rootdir
run $D/rootdir "a directory of root's (handed over by name)"
run $D/run "a directory of titer alone, as /var/run/titer of rc.d (bound as titer)"
[ $fail = 0 ] || exit 1
echo "all passed"
