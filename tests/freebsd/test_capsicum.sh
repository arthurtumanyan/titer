#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
# FreeBSD, as root: seccomp yes is capability mode (Capsicum) and landlock yes the file rules of its sandbox helper
# (src/capsicum.c). titer started as root switches to the user titer and enters capability mode; through the helper
# it still resolves names, connects upstreams, reads its rules again at a reload and reopens a rotated access log; a
# rules file in a directory that was not in the rules at the start is refused at a reload, as under unveil; the
# helper ends with titer, and a helper that ends stops titer. The security review's cases: no rule of a titer gives
# /usr/local/etc (A-3), the /dev/pf descriptor answers DIOCNATLOOK alone (A-4), and the helper's own (A-1, A-2, A-5,
# A-6, A-7: tests/freebsd/capsicum_helper.c). tests/freebsd/test_capsicum.sh [TITER]
set -u
T=${1:-./titer}; case $T in /*) ;; *) T=$PWD/$T;; esac
D=/tmp/capsicum; O=/tmp/capsicum-other
rm -rf $D $O; mkdir -p $D/log $O; chmod 755 $D $O; chown titer $D/log
cleanup() { rm -f $D/serve; [ -n "${NCL:-}" ] && pkill -P $NCL nc 2>/dev/null
            [ -n "${TP:-}" ] && kill $TP 2>/dev/null; rm -rf $D $O; }
capmode() { procstat -s $1 | awk 'NR > 1 { print $10 }' | grep -q C; }   # FLAGS: C, capability mode
trap cleanup EXIT
touch $D/serve
( while [ -e $D/serve ]; do printf 'HTTP/1.0 200 OK\r\nContent-Length: 6\r\n\r\nhello\n' | nc -N -l 127.0.0.1 18199 >/dev/null; done ) \
    >/dev/null 2>&1 & NCL=$!
printf 'host blocked.test -> deny\n' > $D/r.rules
printf 'host localhost -> deny\n' > $O/o.rules
cat > $D/titer.conf <<C
listen 127.0.0.1:18191 proxy
rules $D/r.rules
default allow
user titer
pid_file $D/log/titer.pid
access_log $D/log/access.log
C
chmod 644 $D/*.rules $D/titer.conf $O/o.rules
fail=0
ck() { if [ "$2" = 1 ]; then echo "ok   $1"; else echo "FAIL $1"; fail=1; fi; }
code() { curl -s -m 5 -o /dev/null -w '%{http_code}' -x http://127.0.0.1:18191 "$1"; }
$T -c $D/titer.conf 2>$D/error.log & TP=$!
sleep 2
helper=$(pgrep -P $TP)
ck "titer runs as titer in capability mode" "$([ "$(ps -o user= -p $TP)" = titer ] && capmode $TP && echo 1)"
ck "the sandbox helper runs beside it, not in capability mode" "$([ -n "$helper" ] &&
    ps -o command= -p $helper | grep -q 'sandbox helper' && ! capmode $helper && echo 1)"
ck "an upstream by address" "$([ "$(curl -s -m 5 -x http://127.0.0.1:18191 http://127.0.0.1:18199/)" = hello ] && echo 1)"
ck "an upstream by name (getaddrinfo through the helper)" "$([ "$(code http://localhost:18199/)" = 200 ] && echo 1)"
ck "a rule denies" "$([ "$(code http://blocked.test/)" = 403 ] && echo 1)"
printf 'host blocked2.test -> deny\n' >> $D/r.rules
kill -HUP $TP; sleep 1
ck "a reload reads the rules again" "$([ "$(code http://blocked2.test/)" = 403 ] && echo 1)"
mv $D/log/access.log $D/log/access.log.1
kill -HUP $TP; sleep 1
code http://127.0.0.1:18199/ >/dev/null
sleep 1
ck "the rotated access log is made again and written" "$(grep -q 18199 $D/log/access.log 2>/dev/null && echo 1)"
cp $D/titer.conf $D/titer.conf.0
printf 'rules %s/o.rules\n' $O >> $D/titer.conf
kill -HUP $TP; sleep 1
ck "a rules file outside the rules of the start is refused at a reload" "$(grep -q "$O/o.rules" $D/error.log &&
    [ "$(code http://localhost:18199/)" = 200 ] && echo 1)"
cp $D/titer.conf.0 $D/titer.conf
# A-3: /usr/local/etc holds the ports' configuration and keys; no rule of titer's covers it (only the libraries and
# the shared data of /usr and /usr/local)
U=/usr/local/etc/titer-capsicum-test; mkdir -p $U; printf 'host localhost -> deny\n' > $U/u.rules; chmod 644 $U/u.rules
printf 'rules %s/u.rules\n' $U >> $D/titer.conf
kill -HUP $TP; sleep 1
ck "A-3: a rules file in /usr/local/etc is refused at a reload (no rule gives /usr/local/etc)" "$(grep -q "$U/u.rules" $D/error.log &&
    [ "$(code http://localhost:18199/)" = 200 ] && echo 1)"
rm -rf $U
cp $D/titer.conf.0 $D/titer.conf
kill $TP; sleep 1
ck "the helper ends with titer" "$(! kill -0 $helper 2>/dev/null && echo 1)"
$T -c $D/titer.conf 2>$D/error2.log & TP=$!
sleep 2
helper=$(pgrep -P $TP)
kill -9 $helper; sleep 2
ck "a helper that ends stops titer at once ($helper)" "$([ -n "$helper" ] && ! kill -0 $TP 2>/dev/null &&
    grep -q 'helper process ended' $D/error2.log && echo 1)"
TP=
# the helper's requests that titer's calls never make, and a directory swapped for a link during an open
# (tests/freebsd/capsicum_helper.c)
S=$(cd "$(dirname "$0")/../.." && pwd)
H=$D/h; mkdir -p $H/sw $H.x $H.w; printf 'inside\n' > $H/sw/f; : > $H.w/f; printf 'abcde\n' > $H.x/f; chmod 755 $H.x/f; printf 'outside\n' > $O/f
ln -s $O $H/lnk
if cc -std=c11 -O1 -I$S/src -o $D/caph $S/tests/freebsd/capsicum_helper.c $S/src/capsicum.c $S/src/egress.c -lpthread 2>$D/cc.log; then
    $D/caph $H $O > $D/caph.out 2>&1; r=$?
    sed 's/^/     /' $D/caph.out
    ck "the helper refuses what titer's calls never ask, and no swapped link leads it outside the rules" "$([ $r = 0 ] && echo 1)"
else
    cat $D/cc.log; ck "capsicum_helper.c builds" ""
fi
rm -rf $H.x $H.w
if kldstat -q -m pf; then
    if cc -std=c11 -O1 -I$S/src -o $D/pfc $S/tests/freebsd/pfnat_caps.c $S/src/pfnat.c 2>$D/cc2.log; then
        $D/pfc > $D/pfc.out 2>&1; r=$?
        sed 's/^/     /' $D/pfc.out
        ck "A-4: titer's /dev/pf descriptor answers DIOCNATLOOK alone" "$([ $r = 0 ] && echo 1)"
    else
        cat $D/cc2.log; ck "pfnat_caps.c builds" ""
    fi
else
    echo "skip A-4: pf is not loaded (kldload pf)"
fi
[ $fail = 0 ] || { cat $D/error.log $D/error2.log; exit 1; }
