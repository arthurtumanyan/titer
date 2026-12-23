#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
# Runtime check of titer on OpenBSD and FreeBSD as an unprivileged user (docs/TESTING.md "OpenBSD", "FreeBSD";
# docs/openbsd/STATUS.md): HTTP proxy and SOCKS5 listeners on high ports, a local python3
# http.server as the upstream, the relay (SO_SPLICE on OpenBSD), counters, the control socket, rule-file changes,
# reloads and log rotation under pledge(2) and unveil(2), or capability mode (Capsicum) on FreeBSD.
# Needs curl and python3 (pkg_add curl python3; pkg install curl python3); its files are in $HOME/smoke, removed and
# made again.
# usage: sh tests/openbsd/smoke.sh [TREE]   (TREE: the built source tree, default $HOME/titer-oss)
T=${1:-$HOME/titer-oss}
S=$HOME/smoke
pass=0 fail=0
ok()  { pass=$((pass+1)); echo "PASS $*"; }
bad() { fail=$((fail+1)); echo "FAIL $*"; }
chk() { d=$1; shift; if "$@"; then ok "$d"; else bad "$d"; fi; }
OS=$(uname -s)
sedi() { if [ "$OS" = FreeBSD ]; then sed -i '' "$@"; else sed -i "$@"; fi; }

pkill -f "$S/titer.conf" 2>/dev/null
pkill -f "http.server 18080" 2>/dev/null
sleep 1
rm -rf "$S"; mkdir -p "$S/www" "$S/rules.d"
dd if=/dev/urandom of="$S/www/big.bin" bs=1m count=32 2>/dev/null
dd if=/dev/urandom of="$S/www/mid.bin" bs=1m count=4 2>/dev/null
echo hello > "$S/www/small.txt"
(cd "$S/www" && exec python3 -m http.server 18080 --bind 127.0.0.1 >"$S/http.log" 2>&1) &

cat > "$S/titer.conf" <<EOF
listen 127.0.0.1:13128 proxy name=http
listen 127.0.0.1:11080 socks name=socks
rules $S/rules.d/main.rules
default deny
admin 127.0.0.1:19180
admin_socket $S/ctl.sock
access_log $S/access.log
pid_file $S/titer.pid
seccomp yes
landlock yes
log_level info
EOF
cat > "$S/rules.d/main.rules" <<EOF
client 127.0.0.0/8 -> allow
EOF

"$T/titer" -t -c "$S/titer.conf" > "$S/t.out" 2>&1
chk "titer -t accepts the configuration" test $? -eq 0
"$T/titer" -c "$S/titer.conf" > "$S/titer.log" 2>&1 &
TP=$!
sleep 2
chk "titer is running" kill -0 $TP
if [ "$OS" = FreeBSD ]; then
  grep -q 'seccomp: capability mode (Capsicum)' "$S/titer.log" && ok "capability mode entered (log line)" || bad "capability mode log line missing"
  grep -q 'landlock: file system access restricted' "$S/titer.log" && ok "the sandbox helper's file rules (log line)" || bad "file rules log line missing"
else
  grep -q 'pledge' "$S/titer.log" && ok "pledge applied (log line)" || bad "pledge log line missing"
  grep -qE 'unveil|landlock' "$S/titer.log" && ok "unveil/landlock log line" || bad "unveil log line missing"
fi

# HTTP proxy, small and large (spliced) transfers
r=$(curl -s -x http://127.0.0.1:13128 http://127.0.0.1:18080/small.txt)
chk "http proxy GET small" test "$r" = hello
curl -s -x http://127.0.0.1:13128 -o "$S/big.http" http://127.0.0.1:18080/big.bin
chk "http proxy GET 32 MiB identical" cmp -s "$S/big.http" "$S/www/big.bin"
# CONNECT tunnel (the relay path: SO_SPLICE)
curl -s -p -x http://127.0.0.1:13128 -o "$S/big.connect" http://127.0.0.1:18080/big.bin
chk "http CONNECT tunnel 32 MiB identical" cmp -s "$S/big.connect" "$S/www/big.bin"
# SOCKS5
curl -s --socks5 127.0.0.1:11080 -o "$S/big.socks" http://127.0.0.1:18080/big.bin
chk "socks5 32 MiB identical" cmp -s "$S/big.socks" "$S/www/big.bin"
r=$(curl -s --socks5-hostname 127.0.0.1:11080 http://localhost:18080/small.txt)
chk "socks5 with a name (titer's resolver)" test "$r" = hello
# the base system's client through the HTTP proxy: ftp(1) on OpenBSD, fetch(1) on FreeBSD
if [ "$OS" = FreeBSD ]; then
  http_proxy=http://127.0.0.1:13128 fetch -q -o "$S/small.ftp" http://127.0.0.1:18080/small.txt >/dev/null 2>&1
  chk "fetch(1) via http_proxy" cmp -s "$S/small.ftp" "$S/www/small.txt"
else
  http_proxy=http://127.0.0.1:13128 ftp -V -o "$S/small.ftp" http://127.0.0.1:18080/small.txt >/dev/null 2>&1
  chk "ftp(1) via http_proxy" cmp -s "$S/small.ftp" "$S/www/small.txt"
fi
# parallel transfers
pids=
for i in 1 2 3 4 5 6 7 8; do
  curl -s -p -x http://127.0.0.1:13128 -o "$S/par.$i" http://127.0.0.1:18080/big.bin &
  pids="$pids $!"
done
wait $pids        # the transfers themselves (polling pgrep could look before they had started)
okp=1; for i in 1 2 3 4 5 6 7 8; do cmp -s "$S/par.$i" "$S/www/big.bin" || okp=0; done
chk "8 parallel CONNECT tunnels identical" test $okp -eq 1
# a spliced tunnel's bytes are counted while it runs, not only when the splice settles: a transfer
# held to 1 MB/s by its client, the listing read 2 s in
curl -s -p --limit-rate 1M -x http://127.0.0.1:13128 -o "$S/mid.connect" http://127.0.0.1:18080/mid.bin &
CP=$!
sleep 2
live=$("$T/titer" ctl -s "$S/ctl.sock" conns | sed -n 's/.* down=\([0-9]*\).*/\1/p' | sort -n | tail -1)
chk "a spliced tunnel's bytes counted while it runs (down=${live:-none})" test "${live:-0}" -gt 0
wait $CP
chk "the tunnel held to 1 MB/s: 4 MiB identical" cmp -s "$S/mid.connect" "$S/www/mid.bin"
sleep 1

# every relayed connection ended with its transfer (the end of stream seen)
act=$("$T/titer" ctl -s "$S/ctl.sock" stats | sed -n 's/.*"active":\([0-9]*\).*/\1/p')
chk "no connection left open after the transfers (active=$act)" test "$act" = 0
grep -c ' ok ' "$S/access.log" | sed 's/^/access log ok lines: /'
# access log and byte counters
chk "access log written" test -s "$S/access.log"
grep -q 'socks' "$S/access.log" && ok "access log has the socks listener" || bad "access log lacks socks"
curl -s http://127.0.0.1:19180/metrics > "$S/metrics.txt"
chk "admin /metrics answers" test -s "$S/metrics.txt"
grep -E '^titer_bytes' "$S/metrics.txt" | head -5
down=$(awk '/^titer_bytes_total\{direction="down"\}/{print $2}' "$S/metrics.txt")
[ -z "$down" ] && down=$(grep -E '^titer_bytes.*down' "$S/metrics.txt" | awk '{print $2}' | head -1)
echo "bytes down: $down"
# 11 transfers of 32 MiB went down (and one of 4 MiB)
chk "byte counter counts the spliced bytes (>= 11*32 MiB)" awk -v d="${down:-0}" 'BEGIN{exit !(d+0 >= 11*33554432)}'

# control socket
"$T/titer" ctl -s "$S/ctl.sock" stats > "$S/ctl.stats" 2>&1
chk "titerctl stats over the control socket" test $? -eq 0
head -5 "$S/ctl.stats"
# without -s titerctl uses the socket of the rc.d script (the BSDs have no /run)
"$T/titer" ctl stats > "$S/ctl.default" 2>&1
chk "titerctl without -s: the default socket is /var/run/titer/titer.sock" grep -q '/var/run/titer/titer.sock' "$S/ctl.default"

# rule-file change picked up (kqueue EVFILT_VNODE) without a reload: deny all
echo 'client 127.0.0.0/8 -> deny' > "$S/rules.d/main.rules.new"
mv "$S/rules.d/main.rules.new" "$S/rules.d/main.rules"
sleep 3
code=$(curl -s -o /dev/null -w '%{http_code}' -x http://127.0.0.1:13128 http://127.0.0.1:18080/small.txt)
chk "rule file replaced (rename): deny applied ($code)" test "$code" = 403
echo 'client 127.0.0.0/8 -> allow' > "$S/rules.d/main.rules"   # written in place
sleep 3
r=$(curl -s -x http://127.0.0.1:13128 http://127.0.0.1:18080/small.txt)
chk "rule file written in place: allow again" test "$r" = hello

# configuration reload by SIGHUP: a rules file added ahead of the first one (deny localhost)
echo 'host localhost -> deny' > "$S/rules.d/extra.rules"
{ echo "rules $S/rules.d/extra.rules"; cat "$S/titer.conf"; } > "$S/titer.conf.new" && mv "$S/titer.conf.new" "$S/titer.conf"
kill -HUP $TP; sleep 2
code=$(curl -s -o /dev/null -w '%{http_code}' -x http://127.0.0.1:13128 http://localhost:18080/small.txt)
chk "SIGHUP reload: the added rules file denies localhost ($code)" test "$code" = 403
r=$(curl -s -x http://127.0.0.1:13128 http://127.0.0.1:18080/small.txt)
chk "SIGHUP reload: 127.0.0.1 still allowed" test "$r" = hello
# configuration reload by titerctl: the rules file taken out again
sedi "\|extra.rules|d" "$S/titer.conf"
"$T/titer" ctl -s "$S/ctl.sock" reload > "$S/ctl.reload" 2>&1
chk "titerctl reload answers reloaded" grep -q reloaded "$S/ctl.reload"
r=$(curl -s -x http://127.0.0.1:13128 http://localhost:18080/small.txt)
chk "titerctl reload: localhost allowed again" test "$r" = hello
# a listener added by a reload is held until a restart or a binary upgrade (test_upgrade_supervised.py), and said so
echo 'listen 127.0.0.1:13129 proxy name=http2' >> "$S/titer.conf"
kill -HUP $TP; sleep 2
chk "reload with a new listener: kept until a restart, logged" grep -q 'listen changed; kept' "$S/titer.log"
sedi '/name=http2/d' "$S/titer.conf"
# access log rotation: renamed, then reopened by a reload (under unveil, in capability mode)
mv "$S/access.log" "$S/access.log.1"
kill -HUP $TP; sleep 2
curl -s -x http://127.0.0.1:13128 http://127.0.0.1:18080/small.txt >/dev/null
sleep 1
chk "access log reopened after rotation" test -s "$S/access.log"
grep -q 'access_log.*No such file' "$S/titer.log" && bad "access log reopen error logged" || ok "no access log reopen error"
# an access log in a directory beneath the first one's, made by titer: written there, as Landlock's rule allows
sedi "s|^access_log .*|access_log $S/newlog/deeper/a.log|" "$S/titer.conf"
kill -HUP $TP; sleep 2
curl -s -x http://127.0.0.1:13128 http://127.0.0.1:18080/small.txt >/dev/null
sleep 1
chk "access log in a new directory beneath the first one's: made and written" test -s "$S/newlog/deeper/a.log"
# elsewhere: refused in the sandbox until a restart, the old file kept
O=$(mktemp -d /tmp/titer-smoke-other.XXXXXX)
chmod 755 "$O"
sedi "s|^access_log .*|access_log $O/a.log|" "$S/titer.conf"
kill -HUP $TP; sleep 2
chk "access log in another directory: refused with a message" grep -qE '(under unveil|in capability mode) a new directory elsewhere needs a restart' "$S/titer.log"
test ! -e "$O/a.log" && ok "nothing written in the other directory" || bad "a file was made in the other directory"
rm -rf "$O"
sedi "s|^access_log .*|access_log $S/access.log|" "$S/titer.conf"
kill -HUP $TP; sleep 2
chk "titer still running after reloads" kill -0 $TP

# stop
kill -TERM $TP; sleep 3
kill -0 $TP 2>/dev/null && bad "titer did not stop on SIGTERM" || ok "titer stopped on SIGTERM"
wait $TP; echo "exit status $?"
chk "control socket removed at the stop" test ! -e "$S/ctl.sock"
chk "pid file removed at the stop" test ! -e "$S/titer.pid"
ls "$HOME"/*.core "$S"/*.core 2>/dev/null && bad "core file left" || ok "no core file"
grep -iE 'abort|pledge|unveil|capability|error|warn' "$S/titer.log" | head -20
pkill -f "http.server 18080"
echo "RESULT pass=$pass fail=$fail"
[ "$fail" -eq 0 ]
