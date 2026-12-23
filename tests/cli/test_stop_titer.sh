#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
# The stop helper of the shell tests (tests/cli/stop_titer.sh), with stand-ins for titer:
#  - a process whose last thread ends while the check of stop_titer reads its state: its main thread has ended
#    (state Z) and its other thread ends 1.5 s after the SIGTERM; every command the check could start is slowed
#    by 1 s (awk, cat, cut, grep, sed through PATH), so that the shell collects the process while waiting for one
#    of them. It stopped: no failure counted, status 0 (the helper before took it for running);
#  - a process that ignores SIGTERM: one failure counted, status 124, killed; with set -u and TITER_FAIL_FAST
#    unset (the helper before ended with "unbound variable"), and with TITER_FAIL_FAST=1 (exit 1).
# usage: tests/cli/test_stop_titer.sh [helper]   (default tests/cli/stop_titer.sh)
set -u
H=$(realpath "${1:-$(dirname "$0")/stop_titer.sh}")
pass=0 fails=0
tmp=$(mktemp -d "${TITER_TEST_TMP:-${TMPDIR:-/tmp}}/titer-stop.XXXXXX")
trap 'rm -rf "$tmp"' EXIT
check() { if eval "$2"; then pass=$((pass + 1)); else fails=$((fails + 1)); echo "FAIL: $1 ($3)"; fi; }

mkdir "$tmp/slow"
for c in awk cat cut grep sed; do
    real=$(command -v "$c") && printf '#!/bin/sh\n/bin/sleep 1\nexec %s "$@"\n' "$real" > "$tmp/slow/$c" && chmod 755 "$tmp/slow/$c"
done

# the stand-in: its main thread ends at once (pthread_exit), the other one waits for the file go, then 1.5 s
cat > "$tmp/late.py" <<'PY'
import ctypes, os, signal, sys, threading, time
signal.signal(signal.SIGTERM, signal.SIG_IGN)
go = sys.argv[1]
def last():
    while not os.path.exists(go):
        time.sleep(0.01)
    time.sleep(1.5)
    os._exit(0)
threading.Thread(target=last).start()
open(go + ".ready", "w").close()
ctypes.CDLL(None).pthread_exit(None)
PY

# 1. the end seen while a check reads the state
out=$(cd "$tmp" && bash -c '
    set -u; fail=0
    . "$1"
    python3 late.py go & p=$!
    if [ -e /proc/self/stat ]; then   # (FreeBSD: no /proc, and a process whose main thread ended is not shown as Z)
    for _ in $(seq 100); do read -r s < /proc/$p/stat; s=${s##*) }; [ "${s%% *}" = Z ] && break; sleep 0.05; done
    [ "${s%% *}" = Z ] || { echo "the stand-in main thread did not end"; exit 2; }
    else
    for _ in $(seq 100); do [ -e go.ready ] && break; sleep 0.05; done
    [ -e go.ready ] || { echo "the stand-in did not get ready"; exit 2; }
    fi
    : > go
    PATH=$PWD/slow:$PATH stop_titer $p; rc=$?
    echo "rc=$rc fail=$fail"' x "$H" 2>&1)
check "a process that ended during the check counted as stopped" '[[ "$out" == *"rc=0 fail=0"* ]]' "$out"

# 2. a process that ignores SIGTERM, TITER_FAIL_FAST unset (set -u)
out=$(cd "$tmp" && env -u TITER_FAIL_FAST STOP_TITER_TENTHS=5 bash -c '
    set -u; fail=0
    . "$1"
    python3 -c "import signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(30)" & p=$!
    sleep 0.3
    stop_titer $p; rc=$?
    if [ -e /proc/self/stat ]; then [ -e /proc/$p ]; else kill -0 $p 2> /dev/null; fi && echo "still there"
    echo "rc=$rc fail=$fail"' x "$H" 2>&1)
check "a process that ignores SIGTERM: one failure, status 124, killed" \
    '[[ "$out" == *"FAIL: titer did not stop within 0.5 s of SIGTERM"*"rc=124 fail=1"* && "$out" != *"still there"* && "$out" != *unbound* ]]' "$out"

# 3. the same with TITER_FAIL_FAST=1: exit 1 at once
out=$(cd "$tmp" && TITER_FAIL_FAST=1 STOP_TITER_TENTHS=5 bash -c '
    set -u; fail=0
    . "$1"
    python3 -c "import signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(30)" & p=$!
    sleep 0.3
    stop_titer $p
    echo "went on"' x "$H" 2>&1); rc=$?
check "TITER_FAIL_FAST=1: exit 1 after the failure" '[ "$rc" = 1 ] && [[ "$out" == *"stopped at the first failure (TITER_FAIL_FAST)"* && "$out" != *"went on"* ]]' "rc=$rc $out"

echo "tests/cli/test_stop_titer.sh: $pass/$((pass + fails)) checks passed"
[ "$fails" -eq 0 ]
