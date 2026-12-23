#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
# FreeBSD, as root: the files titer opens as root before the user switch (titer.conf(5) user): a symbolic link on the
# path of access_log is followed only when root made it in a directory only root may change, as the last name and as
# a directory on the way; a link another user made in /tmp (sticky, everyone's) is refused with the reason, and titer
# does not start. open(2) with O_NOFOLLOW reports a link as EMLINK on FreeBSD, ELOOP elsewhere.
#   tests/freebsd/test_logpaths.sh [TITER]
set -u
T=${1:-./titer}; case $T in /*) ;; *) T=$PWD/$T;; esac
D=/var/run/titer-logpaths; rm -rf $D; mkdir -p $D/real $D/run; chmod 755 $D $D/real; chown titer $D/run
L=$(mktemp -u /tmp/titer-lp.XXXXXX)
fail=0
ck() { if [ "$2" = 1 ]; then echo "ok   $1"; else echo "FAIL $1"; fail=1; fi; }
cleanup() { [ -s $D/run/titer.pid ] && kill $(cat $D/run/titer.pid) 2>/dev/null; sleep 1; rm -rf $D; rm -f $L; }
trap cleanup EXIT
conf() {
    cat > $D/titer.conf <<C
listen 127.0.0.1:13997 proxy name=p
default allow
user titer
access_log $1
pid_file $D/run/titer.pid
error_log stderr
C
}
# start titer with access_log $1; true when it runs; its stderr in $D/err
start() {
    conf "$1"; rm -f $D/run/titer.pid
    $T -c $D/titer.conf 2> $D/err & p=$!
    i=0; while [ ! -s $D/run/titer.pid ] && kill -0 $p 2>/dev/null && [ $i -lt 30 ]; do i=$((i+1)); sleep 0.1; done
    sleep 0.3
    kill -0 $p 2>/dev/null
}
stop() { [ -s $D/run/titer.pid ] && kill $(cat $D/run/titer.pid) 2>/dev/null; sleep 1; }

ln -s $D/real/a.log $D/a.log
start $D/a.log; r=$?
ck "a link root made in a directory of root's (the last name): followed, titer runs" "$([ $r = 0 ] && [ -f $D/real/a.log ] && echo 1)"
[ $r = 0 ] || sed 's/^/     /' $D/err
stop
ln -s $D/real $D/logs
start $D/logs/b.log; r=$?
ck "a link root made to a directory on the way: followed" "$([ $r = 0 ] && [ -f $D/real/b.log ] && echo 1)"
[ $r = 0 ] || sed 's/^/     /' $D/err
stop
su -m nobody -c "ln -s $D/real/c.log $L"
start $L; r=$?
ck "a link of another user in /tmp: refused with the reason, titer does not start" "$([ $r != 0 ] && [ ! -e $D/real/c.log ] && grep -q 'is a link titer does not follow as uid 0' $D/err && echo 1)"
sed -n '1,3s/^/     /p' $D/err
[ $fail = 0 ]
