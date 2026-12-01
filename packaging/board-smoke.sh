#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
# Smoke test of a static titer binary on a real board (docs/DEVELOPER.md "Cross builds"), run there as an
# unprivileged user:  sh board-smoke.sh /path/to/titer
# Everything lives in a temporary directory with ports 23910/21080 (proxy, socks) and 29190 (the admin
# endpoint of a second titer, the destination of the proxied requests); both processes are stopped at the end.
# Needs curl. Output: "ok - text" / "FAIL - text", then a summary line; the exit status is the failure count.
set -u
bin=$(cd "$(dirname "$1")" && pwd)/$(basename "$1")
dir=$(mktemp -d /tmp/titer-smoke.XXXXXX)
cd "$dir" || exit 1
fails=0; oks=0
ok() { oks=$((oks + 1)); echo "ok   - $*"; }
nok() { fails=$((fails + 1)); echo "FAIL - $*"; }
check() { d=$1; shift; if "$@" > check.out 2>&1; then ok "$d"; else nok "$d"; sed 's/^/#   /' check.out | head -5; fi; }
# bounded wait: up to $1 tenths of a second
wait_for() { t=$1; shift; i=0; until "$@" > /dev/null 2>&1; do i=$((i + 1)); [ $i -ge "$t" ] && return 1; sleep 0.1; done; }
alive() { kill -0 "$1" 2> /dev/null; }
gone() { ! kill -0 "$1" 2> /dev/null; }
code() { curl -sS -o /dev/null -w '%{http_code}' "$@"; }
metrics() { curl -fsS "$@" | grep -q '^titer_'; }

ln -s "$bin" titer
ln -s "$bin" titerctl
cat > titer.conf <<EOF
listen 127.0.0.1:23910 proxy name=http
listen 127.0.0.1:21080 socks name=socks
admin_socket $dir/titer.sock
pid_file $dir/titer.pid
rules rules.conf
default allow
access_log $dir/access.log json
EOF
printf 'host blocked.example -> deny\n* -> allow\n' > rules.conf
printf 'listen 127.0.0.1:23990 proxy\ndefault deny\nadmin 127.0.0.1:29190\nadmin_users none\n' > target.conf

echo "# $(uname -srm), $(./titer -V | head -1)"
check "titer -V" ./titer -V
check "titer -t" ./titer -t -c titer.conf
./titer -c target.conf 2> target.err & tpid=$!
./titer -c titer.conf 2> titer.err & pid=$!
check "titer started" wait_for 50 grep -q 'started .* worker(s)' titer.err
check "target started" wait_for 50 metrics http://127.0.0.1:29190/metrics
if grep -q 'seccomp: system call filter in place' titer.err; then ok "seccomp filter in place"; else nok "seccomp filter in place"; fi
grep -e seccomp -e landlock titer.err | sed 's/^/#   /'
check "HTTP proxy" metrics -x http://127.0.0.1:23910 http://127.0.0.1:29190/metrics
check "HTTP proxy CONNECT tunnel" metrics -p -x http://127.0.0.1:23910 http://127.0.0.1:29190/metrics
check "SOCKS5 (name resolved by titer)" metrics -x socks5h://127.0.0.1:21080 http://localhost:29190/metrics
check "SOCKS 4" metrics --socks4 127.0.0.1:21080 http://127.0.0.1:29190/metrics
check "SOCKS 4a (name resolved by titer)" metrics --socks4a 127.0.0.1:21080 http://localhost:29190/metrics
check "denied host: 403" test "$(code -x http://127.0.0.1:23910 http://blocked.example/)" = 403
check "denied host through SOCKS5: closed" sh -c '! curl -fsS -o /dev/null -x socks5h://127.0.0.1:21080 http://blocked.example/'
check "access log: ok and denied lines" sh -c 'grep -q "\"listener\":\"socks\".*\"result\":\"ok\"" access.log && grep -q "\"host\":\"blocked.example\".*\"result\":\"denied\"" access.log'
check "titerctl stats" sh -c './titerctl -c titer.conf stats | grep -q "\"connections\""'
printf 'host blocked.example,other.example -> deny\n* -> allow\n' > rules.conf
check "reload by SIGHUP" sh -c "kill -HUP $pid && n=0; until grep -q 'configuration and rules reloaded' titer.err; do n=\$((n + 1)); test \$n -lt 50 || exit 1; sleep 0.1; done"
check "the reloaded rule applies" test "$(code -x http://127.0.0.1:23910 http://other.example/)" = 403
check "same process after the reload" test "$(cat titer.pid)" = "$pid"
check "still serving after the reload" metrics -x http://127.0.0.1:23910 http://127.0.0.1:29190/metrics
rss=$(awk '/^VmRSS/ { print $2 }' /proc/$pid/status); hwm=$(awk '/^VmHWM/ { print $2 }' /proc/$pid/status)
echo "# RSS ${rss} kB (peak ${hwm} kB)"
check "stop by SIGTERM" sh -c "kill $pid && n=0; while kill -0 $pid 2> /dev/null; do n=\$((n + 1)); test \$n -lt 50 || exit 1; sleep 0.1; done"
check "stopped cleanly" grep -q 'titer\[info\]: stopped' titer.err
kill "$tpid" 2> /dev/null; wait_for 50 gone "$tpid" || kill -9 "$tpid" 2> /dev/null
alive "$pid" && kill -9 "$pid" 2> /dev/null
wait 2> /dev/null
cd / && rm -rf "$dir"
echo "# summary: $oks ok, $fails FAIL"
exit "$fails"
