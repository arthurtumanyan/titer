#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
# FreeBSD, as root: titer system apply and undo with the pf anchor titer (firewall yes). tests/freebsd/test_system_apply.sh [TITER]
# vnet jails c (client 10.99.1.2), r (the router: its own pf, forwarding and titer) and s (server 10.99.2.2:80 and :443);
# the host's pf, its forwarding and its journal are never touched (the journal of the test is TITER_JOURNAL in the
# test's directory); the jails share the host's /dev (no devfs of their own over /), and /dev/pf is the pf of the
# vnet of the process that opens it
set -u
T=${1:-./titer}; case $T in /*) ;; *) T=$PWD/$T;; esac
D=/var/run/titer-sysapply; rm -rf $D $D-system; mkdir -p $D; chmod 755 $D     # root's, as titer system apply wants a titer.conf
E0= E1= E2=
kldstat -q -m pflog && PFLOG=kept || PFLOG=loaded     # the test unloads only what it loaded
kldstat -q -m ipfw && IPFW=kept || IPFW=loaded
cleanup() {
    for f in nc.pid hold.pid own.pid titer.pid run/titer.pid keep.pid web.pid; do [ -s $D/$f ] && kill $(cat $D/$f) 2>/dev/null; done
    sleep 1
    # the pairs destroyed inside jail r (one end takes the other along): a jail may stay dying for minutes after
    # jail -r, and its interfaces come back to the host only then; those not yet moved into r, on the host
    for i in $E2 $E0 $E1; do jexec r ifconfig $i destroy 2>/dev/null || ifconfig $i destroy 2>/dev/null; done
    jail -r c r s 2>/dev/null
    [ $PFLOG = loaded ] && kldunload pflog 2>/dev/null
    [ $IPFW = loaded ] && kldunload ipfw 2>/dev/null
    rm -rf $D $D-system
}
trap cleanup EXIT
kldload -n pf if_epair
E0=$(ifconfig epair create); E1=$(ifconfig epair create); B0=${E0%a}b; B1=${E1%a}b
jail -c name=r persist vnet vnet.interface=$E0 vnet.interface=$E1 path=/ host.hostname=r
jail -c name=c persist vnet vnet.interface=$B0 path=/ host.hostname=c
jail -c name=s persist vnet vnet.interface=$B1 path=/ host.hostname=s
jexec r ifconfig lo0 inet 127.0.0.1/8 up
jexec r ifconfig $E0 inet 10.99.1.1/24 up; jexec r ifconfig $E1 inet 10.99.2.1/24 up
jexec r sysctl -q net.inet.ip.forwarding=1 >/dev/null     # routed as before titer: the apply's own change is checked on top
jexec c ifconfig $B0 inet 10.99.1.2/24 up; jexec c route -q add default 10.99.1.1
jexec s ifconfig $B1 inet 10.99.2.2/24 up; jexec s route -q add default 10.99.2.1
jexec s sh -c 'while :; do printf "HTTP/1.0 200 OK\r\nContent-Length: 13\r\n\r\nhello-from-s\n" | nc -N -l 10.99.2.2 80 >/dev/null; done' >/dev/null 2>&1 & echo $! > $D/nc.pid
jexec s sh -c 'while :; do nc -l 10.99.2.2 443 >/dev/null; done' >/dev/null 2>&1 &

cat > $D/titer.conf <<C
listen 0.0.0.0:299 transparent name=lan
firewall yes
firewall_interfaces $E0
firewall_ports 80 443
forwarding ipv4
default allow
user titer
pid_file $D/run/titer.pid
access_log $D/run/access.log
error_log stderr
C
mkdir -p $D/run; chown titer $D/run
J="env TITER_JOURNAL=$D/changes.json"
apply() { jexec r $J $T system apply -c $D/titer.conf; }
fail=0
wait_for() { i=0; until eval "$1" || [ $i -ge $(($2 * 10)) ]; do i=$((i+1)); sleep 0.1; done; eval "$1"; }
ck() { if [ "$2" = 1 ]; then echo "ok   $1"; else echo "FAIL $1"; fail=1; fi; }
fwd() { jexec r sysctl -n net.inet.ip.forwarding; }
rules() { jexec r pfctl -a titer -sr 2>/dev/null; }
get() { jexec c fetch -q -T 3 -o - http://10.99.2.2/index.html 2>/dev/null; }

out=$($T system show -c $D/titer.conf 2>&1)
ck "show prints the anchor's rules as pfctl input" "$(printf '%s' "$out" | grep -q "^pfctl -a titer -f -" && printf '%s' "$out" | grep -q "rdr-to 127.0.0.1 port 299" && echo 1)"

out=$(apply 2>&1); rc=$?
ck "pf disabled: the apply refuses and says how to enable pf" "$([ $rc != 0 ] && printf '%s' "$out" | grep -q "pf is not enabled" && echo 1)"
printf 'pass all\n' > $D/pf.conf; jexec r pfctl -q -f $D/pf.conf; jexec r pfctl -q -e 2>/dev/null
jexec r sysctl -q net.inet.ip.forwarding=0 >/dev/null
out=$(apply 2>&1); rc=$?
ck "no anchor \"titer\" in pf's rules: the apply refuses with the line to add" "$([ $rc != 0 ] && printf '%s' "$out" | grep -q '^    anchor "titer"$' && echo 1)"
ck "a refused apply leaves the forwarding and the anchor as they were" "$([ "$(fwd)" = 0 ] && [ -z "$(rules)" ] && echo 1)"

printf 'anchor "titer"\npass all\n' > $D/pf.conf; jexec r pfctl -q -f $D/pf.conf
i=0; until jexec c nc -z -w 1 10.99.2.2 80 2>/dev/null || [ $i -ge 10 ]; do i=$((i+1)); sleep 1; done
jexec c sh -c 'sleep 60 | nc 10.99.2.2 443' >/dev/null 2>&1 & echo $! > $D/hold.pid
sleep 1
ck "a connection to a redirected port forwarded before the apply" "$(jexec r pfctl -ss | grep -q '10.99.2.2:443 <- 10.99.1.2' && echo 1)"
out=$(apply 2>&1); rc=$?
echo "$out" | sed 's/^/     /'
ck "the apply loads the anchor (rdr-to titer's port on $E0)" "$([ $rc = 0 ] && rules | grep -q "pass in quick on $E0 inet proto tcp from any to ! <titer_local> port = http .*rdr-to 127.0.0.1 port 299" && echo 1)"
ck "the apply sets net.inet.ip.forwarding" "$([ "$(fwd)" = 1 ] && echo 1)"
ck "the connection from before the apply is ended (its state)" "$(printf '%s' "$out" | grep -q "[1-9][0-9]* forwarded connection(s) of the redirected ports ended" && ! jexec r pfctl -ss | grep -q '10.99.2.2:443 <- 10.99.1.2' && echo 1)"
ck "the journal names the pf anchor and the sysctl" "$(grep -q '"pf-anchor"' $D/changes.json && grep -q '"net.inet.ip.forwarding"' $D/changes.json && echo 1)"
bid=$(sysctl -x kern.boot_id | sed 's/.*Dump:0x//')
ck "the journal's boot is kern.boot_id" "$([ ${#bid} = 32 ] && grep -q "\"$bid\"" $D/changes.json && echo 1)"

jexec r $J $T -c $D/titer.conf 2>$D/run/error.log & sleep 2
got=$(get)
ck "the client's request reaches the server through titer" "$([ "$got" = hello-from-s ] && echo 1)"
ck "the access log names the destination the client asked for" "$(grep -q ' 10.99.1.2:[0-9]* 10.99.2.2:80 .* ok ' $D/run/access.log && echo 1)"

# an address the router gets after the apply (an alias, as a new DHCP lease or SLAAC address would be), on an
# interface of firewall_interfaces, on an interface made after the apply, and on one of another FIB: a LAN
# connection to it is the router's own, never redirected to titer and relayed from the router's address
cat > $D/own.py <<'PY'
import socket, sys
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind((sys.argv[1], 80)); s.listen(8)
while True:
    c, a = s.accept()
    try:
        c.settimeout(60); c.recv(4096)
        b = ("own %s" % a[0]).encode()
        c.sendall(b"HTTP/1.0 200 OK\r\nContent-Length: %d\r\n\r\n" % len(b) + b)
    except OSError:
        pass
    c.close()
PY
own() {     # ADDR: the router's own server on ADDR:80 answers "own CLIENT"; what the client gets
    jexec r python3 $D/own.py $1 >/dev/null 2>&1 & echo $! > $D/own.pid
    wait_for "jexec r nc -z -w 1 $1 80 2>/dev/null" 5
    jexec c fetch -q -T 3 -o - http://$1/ 2>/dev/null
    kill $(cat $D/own.pid) 2>/dev/null; rm -f $D/own.pid
}
jexec r ifconfig $E0 inet 10.99.1.50/32 alias
got=$(own 10.99.1.50)
ck "an address added after the apply is not redirected: its own server sees the client ($got)" "$([ "$got" = "own 10.99.1.2" ] && echo 1)"
# made on the host and moved into r: a pair made inside r takes unit 0 of r's own cloner, whose name (epair0a) may be
# one the host made and moved in already
E2=$(ifconfig epair create); ifconfig $E2 vnet r; ifconfig ${E2%a}b vnet r; jexec r ifconfig $E2 inet 10.99.8.1/24 up
got=$(own 10.99.8.1)
ck "an interface made after the apply: its address is not redirected ($got)" "$([ "$got" = "own 10.99.1.2" ] && echo 1)"
jexec r sysctl -q net.fibs=2 >/dev/null     # the vnet's own count of FIBs, gone with the jail
jexec r ifconfig ${E2%a}b fib 1; jexec r ifconfig ${E2%a}b inet 10.99.7.1/24 up
# with forwarding on, FreeBSD does not deliver a LAN packet (FIB 0) to an address of a FIB 1 interface, titer or not:
# what is checked is that titer does not take it (a relay from FIB 0 would fail as well)
own 10.99.7.1 >/dev/null
ck "an address of an interface in FIB 1 made after the apply is left to pf.conf, not taken by titer" "$(wait_for "grep -q ' 10.99.7.1:80 ' $D/run/access.log" 2 || echo 1)"
ck "titer saw none of them" "$(grep -qE ' 10\.99\.(1\.50|8\.1|7\.1):80 ' $D/run/access.log || echo 1)"

st1=$(jexec r $J $T system status 2>&1)
ck "titer system status reads from pf that the anchor is loaded, with its rules ($(printf '%s' "$st1" | grep 'pf anchor' | cut -c1-80))" \
    "$(printf '%s' "$st1" | grep -qE 'pf anchor titer: loaded, [1-9][0-9]* rule\(s\)' && echo 1)"
# the anchor emptied by hand while titer's record stays: status says so
jexec r pfctl -q -a titer -F rules 2>/dev/null
st2=$(jexec r $J $T system status 2>&1)
ck "the anchor emptied by hand: titer system status says it is not loaded, its record kept ($(printf '%s' "$st2" | grep 'pf anchor' | cut -c1-80))" \
    "$(printf '%s' "$st2" | grep -q 'pf anchor titer: not loaded (no rule in pf)' && echo 1)"
apply > /dev/null 2>&1
before=$(rules); out=$(apply 2>&1)
ck "a second apply of the same plan leaves the anchor as it is" "$([ "$(rules)" = "$before" ] && [ "$(fwd)" = 1 ] && echo 1)"

kill -9 $(cat $D/run/titer.pid); sleep 1
got=$(get)
ck "titer killed: the anchor stays and the client is refused, never forwarded past titer" "$([ -z "$got" ] && [ -n "$(rules)" ] && echo 1)"

jexec r $J $T system undo --stop -c $D/titer.conf; rc=$?
ck "the service's stop (undo --stop) empties the anchor and keeps the forwarding" "$([ $rc = 0 ] && [ -z "$(rules)" ] && [ "$(fwd)" = 1 ] && echo 1)"
got=$(get)
ck "after the undo the client goes to the server directly" "$([ "$got" = hello-from-s ] && echo 1)"

# firewall_forward deny: TCP and UDP the LAN would forward past titer refused (a reset), DNS among them
cat >> $D/titer.conf <<C
firewall_forward deny
firewall_bypass tcp/8080
C
out=$(apply 2>&1); rc=$?
echo "$out" | sed 's/^/     /'
ck "firewall_forward deny loads, logged to pflog0" "$([ $rc = 0 ] && rules | grep -q "block return in log quick on $E0 proto tcp" && echo 1)"
jexec s sh -c 'nc -l 10.99.2.2 22 >/dev/null & nc -l 10.99.2.2 8080 >/dev/null &'
# the drops counted from pflog0 (bpf, opened as root before titer switches its user)
kldload -n pflog; jexec r ifconfig pflog0 create 2>/dev/null; jexec r ifconfig pflog0 up
printf 'admin 127.0.0.1:9681\nadmin_users none\n' >> $D/titer.conf
jexec r $J $T -c $D/titer.conf 2>$D/run/error2.log & sleep 2
ck "a forwarded connection to another port is refused" "$(jexec c nc -z -w 3 10.99.2.2 22 2>/dev/null || echo 1)"
ck "firewall_bypass tcp/8080 passes" "$(jexec c nc -z -w 3 10.99.2.2 8080 2>/dev/null && echo 1)"
sleep 2
st=$(jexec r fetch -q -o - http://127.0.0.1:9681/stats 2>/dev/null)
ck "titer counts the drops from pflog0 (forward_drops: bound, counting, tcp/22)" "$(printf '%s' "$st" | grep -q '"forward_drops":{"bound":true,"reason":"counting"' && printf '%s' "$st" | grep -q '"proto":"tcp","port":22' && echo 1)"
ck "the refusal's access log line: firewall 10.99.1.2 10.99.2.2:22 - tcp rule=0 forward-denied" "$(grep -q ' firewall 10.99.1.2 10.99.2.2:22 - tcp rule=0 forward-denied' $D/run/access.log && echo 1)"
kill $(cat $D/run/titer.pid) 2>/dev/null; sleep 1
jexec r $J $T system undo -c $D/titer.conf
ck "undo takes everything back: the anchor empty, the forwarding as before titer" "$([ -z "$(rules)" ] && [ "$(fwd)" = 0 ] && echo 1)"
ck "the journal is empty after the undo" "$([ -z "$(jexec r $J $T system status 2>/dev/null | grep -E 'pf-anchor|sysctl')" ] && echo 1)"

# keep_client_ip (titer as root): pf has no divert-reply, so titer's rules of ipfw (beside pf, set 30, rules 50-59)
# take the server's answers to the client's address to titer; ipfw loaded accepting by default, as the hint says
[ $IPFW = loaded ] && { kenv -q net.inet.ip.fw.default_to_accept=1; kldload ipfw; }
jexec r sysctl -q net.inet.ip.forwarding=1 >/dev/null     # routed again (the undo above set it back to 0)
cat > $D/keep.conf <<C
listen 0.0.0.0:299 tproxy name=lan keep_client_ip
firewall yes
firewall_interfaces $E0
firewall_ports 8000
forwarding ipv4
default allow
pid_file $D/keep.pid
access_log $D/keep-access.log
error_log stderr
C
cat > $D/web.py <<'PY'
import http.server, sys
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/slow":
            __import__("time").sleep(3)
        b = self.client_address[0].encode()
        self.send_response(200); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
    def log_message(self, *a): pass
http.server.ThreadingHTTPServer(("10.99.2.2", 8000), H).serve_forever()
PY
jexec s /usr/local/bin/python3 $D/web.py >/dev/null 2>&1 & echo $! > $D/web.pid
wait_for "jexec c nc -z -w 1 10.99.2.2 8000 2>/dev/null" 5 >/dev/null
ck "keep_client_ip: before the apply the server answers the client directly" "$([ "$(jexec c fetch -q -T 5 -o - http://10.99.2.2:8000/ 2>/dev/null)" = 10.99.1.2 ] && echo 1)"
kapply() { jexec r $J $T system apply -c $D/keep.conf; }
ipfwr() { jexec r ipfw -S list 50-59 2>/dev/null; }
out=$($T system show -c $D/keep.conf 2>&1)
ck "show prints titer's ipfw rules as ipfw input (the state, the fwd to the loopback address)" "$(printf '%s' "$out" | grep -q "^ipfw -q /dev/stdin" && printf '%s' "$out" | grep -q "^add 53 set 30 skipto 58 tcp from not me to any ip4 out not recv \* sockarg record-state :titer defer-action$" && printf '%s' "$out" | grep -q "^add 58 set 30 fwd 127.0.0.1,1023 ip4 from any to any in$" && echo 1)"
jexec r ipfw -q add 55 count ip from any to any
out=$(kapply 2>&1); rc=$?
ck "a rule of 50-59 that is not titer's: the apply refuses and names it ($(printf '%s' "$out" | head -1 | cut -c1-90))" "$([ $rc != 0 ] && printf '%s' "$out" | grep -q "ipfw rules 00055 are not titer's" && [ -z "$(rules)" ] && echo 1)"
jexec r ipfw -q delete 55
jexec r ipfw -q add 20000 set 30 count ip from any to any     # the system's own rule in set 30, outside 50-59
out=$(kapply 2>&1); rc=$?
echo "$out" | sed 's/^/     /'
ck "the apply loads titer's ipfw rules (set 30) beside the anchor" "$([ $rc = 0 ] && ipfwr | grep -q '^00058 set 30 fwd 127.0.0.1,1023 ip4 from any to any in' && [ "$(ipfwr | grep -vc ' set 30 ')" = 0 ] && rules | grep -q 'rdr-to 127.0.0.1 port 299' && echo 1)"
ck "the journal names the ipfw rules" "$(grep -q '"ipfw-rules"' $D/changes.json && echo 1)"
jexec r $J $T -c $D/keep.conf 2>$D/run/error3.log & sleep 2
wait_for "jexec c nc -z -w 1 10.99.2.2 8000 2>/dev/null" 5 >/dev/null
got=$(jexec c fetch -q -T 5 -o - http://10.99.2.2:8000/ 2>/dev/null)
ck "keep_client_ip: the server sees the client's own address through titer (got '$got')" "$([ "$got" = 10.99.1.2 ] && grep -q ' 10.99.1.2:[0-9]* 10.99.2.2:8000 .* ok ' $D/keep-access.log && echo 1)"
# ipfw loaded after pf (its packet filter runs after pf's): a connection held through titer records one state, titer's
# connection to the server, none of the answers pf's rdr-to sends back to the client from the server's address
jexec c fetch -q -T 8 -o /dev/null http://10.99.2.2:8000/slow 2>/dev/null & p1=$!
sleep 1.5
n=$(jexec r ipfw -d list 2>/dev/null | grep -c ' STATE .*:titer$')
wait $p1
ck "one state per connection through titer, none of pf's rdr-to answers ($n)" "$([ "$n" = 1 ] && echo 1)"
st3=$(jexec r $J $T system status 2>&1)
ck "titer system status reads from ipfw that its rules are loaded ($(printf '%s' "$st3" | grep 'ipfw rules' | cut -c1-90))" \
    "$(printf '%s' "$st3" | grep -qE 'ipfw rules 50-59 of set 30 .*: loaded, [1-9][0-9]* rule\(s\)' && echo 1)"
kill $(cat $D/keep.pid) 2>/dev/null; sleep 1
jexec r $J $T system undo -c $D/keep.conf
ck "undo takes the ipfw rules back (50-59 empty), the anchor too" "$([ -z "$(ipfwr)" ] && [ -z "$(rules)" ] && ! grep -q '"ipfw-rules"' $D/changes.json && echo 1)"
ck "the system's own rule 20000 of set 30 stays through apply and undo" "$(jexec r ipfw -S list 20000 2>/dev/null | grep -q '^20000 set 30 count' && echo 1)"
jexec r ipfw -q delete 20000
got=$(jexec c fetch -q -T 5 -o - http://10.99.2.2:8000/ 2>/dev/null)
ck "after the undo the client goes to the server directly" "$([ "$got" = 10.99.1.2 ] && echo 1)"
# the journal's lock is a regular file of root's with one link: another name of it, put where only
# root may write, is refused before anything is changed; the journal's directory is made with mode 0711 whatever the
# umask: the unit's umask would leave 0710, which titer's user cannot enter
JD=$D/jd
jj() { jexec r env TITER_JOURNAL=$JD/changes.json "$T" system "$@"; }
mkdir -p $JD; chmod 755 $JD; : > $D/lock2; ln $D/lock2 $JD/changes.json.lock
out=$(jj apply -c $D/titer.conf 2>&1); rc=$?
ck "a lock with two names: apply refused, nothing applied, no journal" "$([ $rc != 0 ] && printf '%s' "$out" | grep -q "changes.json.lock: not a regular file of root's with one link" && [ -z "$(rules)" ] && [ ! -e $JD/changes.json ] && echo 1)"
out=$(jj undo 2>&1); rc=$?
ck "... undo refused too" "$([ $rc != 0 ] && printf '%s' "$out" | grep -q "not a regular file of root's with one link" && echo 1)"
rm -f $JD/changes.json.lock $D/lock2
jj apply -c $D/titer.conf >/dev/null 2>&1; rc=$?
ck "the lock made again, one link (root's, a regular file): apply goes on, the anchor loaded" "$([ $rc = 0 ] && [ -n "$(rules)" ] && [ "$(stat -f '%u %l' $JD/changes.json.lock)" = '0 1' ] && echo 1)"
jj undo --stop -c $D/titer.conf >/dev/null 2>&1; rm -rf $JD
ck "... taken back (the anchor empty)" "$([ -z "$(rules)" ] && echo 1)"
(umask 027; jj apply -c $D/titer.conf >/dev/null 2>&1)
ck "umask 027, first apply: the journal's directory made 0 711, the journal 0644" "$([ "$(stat -f '%u %Lp' $JD)" = '0 711' ] && [ "$(stat -f '%Lp' $JD/changes.json)" = 644 ] && echo 1)"
jj undo --stop -c $D/titer.conf >/dev/null 2>&1; rm -rf $JD
(umask 027; jj undo >/dev/null 2>&1)
ck "umask 027, undo before any apply (the lock makes the directory): 0 711" "$([ "$(stat -f '%u %Lp' $JD)" = '0 711' ] && echo 1)"
(umask 027; jj apply -c $D/titer.conf >/dev/null 2>&1)
ck "... and 0 711 after the apply that follows" "$([ "$(stat -f '%u %Lp' $JD)" = '0 711' ] && [ -n "$(rules)" ] && echo 1)"
jj undo --stop -c $D/titer.conf >/dev/null 2>&1; rm -rf $JD
ck "... taken back, the anchor empty" "$([ -z "$(rules)" ] && echo 1)"
# a journal in a directory the service user may write (it could take root's journal away or swap it): refused
mkdir -p $D/run/sys; chown titer $D/run/sys
out=$(jexec r env TITER_JOURNAL=$D/run/sys/changes.json $T system status 2>&1)
ck "a journal directory that titer's user may write is refused" "$(printf '%s' "$out" | grep -q "not a directory of root's" && echo 1)"
[ $fail = 0 ] || { tail -20 $D/run/error.log $D/run/error2.log $D/run/error3.log; printf '%s\n' "$st" | head -c 600; exit 1; }
