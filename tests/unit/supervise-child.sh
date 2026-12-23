#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
# Stand-in for titer under the test build of titer-supervise (tests/unit/test_supervise.c): MODE DIR.
# Every start appends a line to DIR/starts; the mode says how this start ends.
mode=$1 dir=$2
echo $$ >> "$dir/starts"
n=$(wc -l < "$dir/starts")
case $mode in
crash)  [ "$n" -ge 2 ] && exit 0; kill -9 $$ ;;   # killed at the first start, a clean exit at the second
fail)   exit 3 ;;                                  # refused at the start
late)   [ "$n" -ge 2 ] && exit 0; sleep 4; exit 1 ;; # a non-zero exit after the start window
clean)  exit 0 ;;
spew)   if [ "$n" -ge 2 ]; then                    # the second start: is the flood of the first still running?
            y=$(cat "$dir/yes"); kill -0 "$y" 2>/dev/null && echo running >> "$dir/flooding"; kill "$y"
            i=0                                         # when the test says so: a line of its own, then the end
            while [ ! -e "$dir/go" ] && [ $i -lt 100 ]; do sleep 0.1; i=$((i + 1)); done; echo after-flood >&2; exit 0
        fi
        yes >&2 & echo $! > "$dir/yes"; sleep 4; kill -9 $$ ;;  # stderr flooded by a child, then killed
wait)   trap 'echo hup >> "$dir/signals"' HUP
        trap 'echo term >> "$dir/signals"; kill $s 2>/dev/null; exit 0' TERM
        echo ready > "$dir/ready"
        while :; do sleep 30 & s=$!; wait $s; done ;;
say)    echo "out-line $$"; echo "err-line $$" >&2       # stdout and stderr, then refused at the start
        printf 'last-without-newline' >&2; exit 3 ;;
flood)  exec "$SUP_TEST_SELF" flood "$dir" ;;      # asks the supervisor and never reads its answers
upexit) exec "$SUP_TEST_SELF" upexit "$dir" ;;    # asks for an upgrade, ends with 0 before deciding it
esac
exit 99
