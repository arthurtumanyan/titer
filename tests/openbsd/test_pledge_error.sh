#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
# OpenBSD: titer.conf(5) seccomp under pledge(2). A library given to titer by LD_PRELOAD makes, from a thread of its
# own, a call no promise allows (chroot(2)) every 200 ms. With seccomp log (the promise error) each such call after
# the pledge fails with ENOSYS and titer goes on serving; ktrace -t p records the refused calls (the kernel logs none
# under error). With seccomp yes the first one ends titer with SIGABRT (exit 134). Unprivileged (the test's own
# user, 127.0.0.1). usage: sh tests/openbsd/test_pledge_error.sh [TITER]   (default ./titer)
set -u
B=$(cd "$(dirname "${1:-./titer}")" && pwd)/$(basename "${1:-./titer}")
[ -x "$B" ] || { echo "test_pledge_error.sh: no titer at $B"; exit 2; }
W=$(mktemp -d "${TMPDIR:-/tmp}/titer-pledge.XXXXXXXX")
pass=0 fail=0
chk() { d=$1; shift; if "$@"; then pass=$((pass+1)); echo "ok   $d"; else fail=$((fail+1)); echo "FAIL $d"; fi; }
P=""
cleanup() { [ -n "$P" ] && kill -9 "$P" 2>/dev/null; rm -rf "$W"; }
trap cleanup EXIT INT TERM
cat > "$W/probe.c" <<'EOF'
#include <errno.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
static void *probe(void *a)
{
    (void)a;
    for (int i = 0; i < 300; i++) {
        usleep(200000);
        int r = chroot("/");
        dprintf(2, "probe: chroot %s\n", r ? strerror(errno) : "ok");
    }
    return NULL;
}
__attribute__((constructor)) static void start(void)
{
    pthread_t t;
    if (strcmp(getprogname(), "titer") == 0 && pthread_create(&t, NULL, probe, NULL) == 0)
        pthread_detach(t);
}
EOF
cc -std=c11 -fPIC -shared -pthread -o "$W/probe.so" "$W/probe.c" || { echo "test_pledge_error.sh: cc failed"; exit 2; }
PORT=$((20000 + $$ % 20000))

# start MODE: titer with seccomp MODE under the probe (ktrace -t p of it into $W/kt.MODE); its pid in P
start() {
	printf 'listen 127.0.0.1:%s proxy name=p\ndefault allow\nseccomp %s\nlog_level info\n' $PORT $1 > "$W/$1.conf"
	ktrace -f "$W/kt.$1" -t p env LD_PRELOAD="$W/probe.so" "$B" -c "$W/$1.conf" > "$W/$1.err" 2>&1 &
	P=$!
}
# within N tenths of a second, the regular expression in file F
waitfor() { n=0; while [ $n -lt $3 ]; do grep -qE "$1" "$2" 2>/dev/null && return 0; sleep 0.1; n=$((n+1)); done; return 1; }

start log
waitfor 'restricted by pledge\(".* error"\)' "$W/log.err" 300
chk "seccomp log: titer pledges with the promise error" grep -q 'restricted by pledge(".* error")' "$W/log.err"
waitfor 'probe: chroot Function not implemented' "$W/log.err" 50
sleep 1
chk "seccomp log: a refused call after the pledge fails with ENOSYS" \
	grep -q 'probe: chroot Function not implemented' "$W/log.err"
n=$(grep -c 'probe: chroot Function not implemented' "$W/log.err")
chk "seccomp log: titer goes on after $n refused calls" kill -0 $P
chk "seccomp log: titer still accepts connections" sh -c "nc -z -w 2 127.0.0.1 $PORT >/dev/null 2>&1"
kill $P; wait $P 2>/dev/null; P=""
chk "seccomp log: ktrace -t p records the refused calls" sh -c "kdump -f '$W/kt.log' | grep -q 'PLDG *chroot'"

start yes
waitfor 'restricted by pledge' "$W/yes.err" 300
chk "seccomp yes: titer pledges without the promise error" \
	sh -c "grep 'restricted by pledge' '$W/yes.err' | grep -vq ' error\")'"
n=0; while [ $n -lt 50 ] && kill -0 $P 2>/dev/null; do sleep 0.1; n=$((n+1)); done
wait $P; st=$?; P=""
chk "seccomp yes: the first refused call ends titer with SIGABRT (exit $st)" [ $st = 134 ]
chk "seccomp yes: no refused call returned to titer" sh -c "! grep -q 'probe: chroot Function not implemented' '$W/yes.err'"

echo "test_pledge_error.sh: $pass passed, $fail failed"
[ $fail = 0 ]
