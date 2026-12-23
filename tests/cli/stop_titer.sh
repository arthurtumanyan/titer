# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
# The stop of a background titer in the shell tests (sourced by tests/cli/test_cli.sh; checked by
# tests/cli/test_stop_titer.sh). Uses the caller's counter `fail`.

# A process runs unless it has ended: its /proc/PID/stat is read once, by the shell itself (no command started),
# and a file that cannot be read (the process waited for) or the state Z or X (ended, not yet waited for) is not
# running. A check that looked for the file and then read it with a command of its own was fooled: the shell waits
# for that command and, in the same wait, collects the ended titer, so the read failed and an ended titer counted
# as running (a false "did not stop" under load).
# Without /proc/PID/stat (FreeBSD) the builtin kill -0 asks the kernel, again without a command started: a process
# ended and not yet collected still counts as running, until the shell collects it in the next sleep of the loop.
if [ -e /proc/self/stat ]; then
running() {
    local st
    { read -r st < "/proc/$1/stat"; } 2> /dev/null || return 1
    st=${st##*) }
    case ${st%% *} in Z|X|x|'') return 1 ;; esac
}
else
running() { kill -0 "$1" 2> /dev/null; }
fi

# SIGTERM, then at most STOP_TITER_TENTHS tenths of a second (default 50: 5 s; titer needs milliseconds). The loop
# that sees the end decides: a titer that does not stop is killed and counted as a failure (a plain `wait` would hang
# the whole test instead), with exit 1 at once when TITER_FAIL_FAST is set.
stop_titer() {
    local i t=${STOP_TITER_TENTHS:-50}
    kill -TERM "$1" 2> /dev/null
    for ((i = 0; i < t; i++)); do
        running "$1" || { wait "$1"; return; }
        sleep 0.1
    done
    running "$1" || { wait "$1"; return; }
    kill -KILL "$1" 2> /dev/null; wait "$1" 2> /dev/null
    fail=$((fail + 1)); echo "FAIL: titer did not stop within $((t / 10)).$((t % 10)) s of SIGTERM"
    [ -n "${TITER_FAIL_FAST:-}" ] && { echo "$0: stopped at the first failure (TITER_FAIL_FAST)"; exit 1; }
    return 124
}
