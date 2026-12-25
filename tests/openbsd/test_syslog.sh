#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
# OpenBSD, as root: `access_log syslog` (text and json) and `error_log syslog` reach syslogd. titer logs by
# sendsyslog(2) there (tests/integ/test_logging.py stands in for syslogd by a socket on /dev/klog, with the lab's syslogd
# stopped), so the lines are read here where syslog.conf(5) puts facility daemon at severity info: /var/log/daemon (the host's
# own file; the lines are found by titer's pid). Checked: one line per connection with the tag titer[PID], the text
# form of the access log and its json form (each a JSON object), titer's own start line by error_log syslog.
# tests/openbsd/test_syslog.sh [TITER]
set -u
T=${1:-./titer}; case $T in /*) ;; *) T=$PWD/$T;; esac
D=/var/run/titer-test-syslog; rm -rf $D; mkdir -p $D; chmod 755 $D
LOG=/var/log/daemon
fail=0
ck() { if [ "$2" = 1 ]; then echo "ok   $1"; else echo "FAIL $1"; fail=1; fi; }
SRV= TP=
cleanup() { [ -n "$TP" ] && kill $TP 2>/dev/null; [ -n "$SRV" ] && kill $SRV 2>/dev/null; rm -rf $D; }
trap cleanup EXIT
trap 'exit 1' INT TERM
wait_for() { n=0; while [ $n -lt $2 ]; do eval "$1" && return 0; sleep 0.1; n=$((n + 1)); done; return 1; }
python3 -c 'import http.server, socketserver
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        b = b"hello\n"; self.send_response(200); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
    def log_message(self, *a): pass
socketserver.TCPServer.allow_reuse_address = True
socketserver.TCPServer(("127.0.0.1", 18201), H).serve_forever()' & SRV=$!
wait_for "nc -z 127.0.0.1 18201 2>/dev/null" 50 || { echo "FAIL the test's HTTP server did not start"; exit 1; }
printf '* -> allow\n' > $D/r.conf
run() {     # run FORMAT: titer with access_log syslog FORMAT, three requests; prints titer's pid
    cat > $D/t.conf <<C
listen 127.0.0.1:18200 proxy name=pxs
rules $D/r.conf
access_log syslog $1
error_log syslog
C
    "$T" -c $D/t.conf 2>/dev/null & TP=$!
    wait_for "fstat -p $TP 2>/dev/null | grep -q ':18200'" 50
    for i in 1 2 3; do curl -s -m 3 -x http://127.0.0.1:18200 http://127.0.0.1:18201/syslog-$i >/dev/null; done
    sleep 1
    kill $TP; wait $TP 2>/dev/null; TP=
}
run ""
p=$(grep -o 'titer\[[0-9]*\]: .* pxs 127.0.0.1:[0-9]* 127.0.0.1:18201 ' $LOG | tail -1 | sed 's/titer\[\([0-9]*\)\].*/\1/')
lines=$(grep -c "titer\[$p\]: .* pxs 127.0.0.1:[0-9]* 127.0.0.1:18201 127.0.0.1 http rule=1 ok " $LOG)
ck "access_log syslog: one line per connection in $LOG with the tag titer[$p] ($lines of 3)" "$([ -n "$p" ] && [ "$lines" = 3 ] && echo 1)"
ck "error_log syslog: titer's start line in $LOG under the same tag" "$(grep -q "titer\[$p\]: .*started [0-9]* worker" $LOG && echo 1)"
run json
p=$(grep -o 'titer\[[0-9]*\]: {.*"listener": *"pxs"' $LOG | tail -1 | sed 's/titer\[\([0-9]*\)\].*/\1/')
ok=$(grep "titer\[$p\]: {" $LOG | sed 's/^.*titer\[[0-9]*\]: //' | python3 -c 'import json,sys
n=0
for l in sys.stdin:
    o=json.loads(l)
    n += o.get("listener") == "pxs" and o.get("result") == "ok"
print(n)' 2>&1)
ck "access_log syslog json: one JSON object per connection under titer[$p] ($ok of 3)" "$([ -n "$p" ] && [ "$ok" = 3 ] && echo 1)"
[ $fail = 0 ] && echo "all checks passed"
exit $fail
