#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
# FreeBSD, as root: titer system undo --low-port and apply --start with the firewall an earlier release loaded for a
# transparent listener on a port of 1024 or above. The holder of the port is read from
# the kernel's tables (net.inet.tcp.pcblist, net.inet.udp.pcblist, kern.file, kern.proc.pathname): a running titer
# (this binary, its own -c) that holds the redirect's protocol, family and address on its port keeps the redirect,
# one on tcp alone or on another address does not, one stopped, a copy of titer under another path,
# another program, and a titer whose binary was replaced (no path in kern.proc.pathname) do not. One vnet jail r with
# its own pf ('anchor "titer"', 'pass all') and a journal in the test's directory (TITER_JOURNAL): the host's pf,
# forwarding and journal are never touched. usage: doas sh tests/freebsd/test_lowport.sh [TITER]
set -u
T=${1:-./titer}; case $T in /*) ;; *) T=$PWD/$T;; esac
top=$(cd "$(dirname "$0")/../.." && pwd)
PF=/var/run/titer-lptest.pid     # the test's daemon(8), as the rc script's of a profile lptest
D=/var/run/titer-lowport; rm -rf $D $D-system; mkdir -p $D/bin; chmod 755 $D     # root's, as titer system apply wants
[ "$(id -u)" = 0 ] || { echo "test_lowport.sh: run as root"; exit 2; }
"$T" -V 2>/dev/null | grep -qw firewall || { echo "test_lowport.sh: $T has no feature firewall"; exit 77; }
E0=
cleanup() {
    for f in $D/*.pid $PF; do [ -s "$f" ] && kill "$(cat "$f")" 2>/dev/null; done
    rm -f $PF
    sleep 0.5
    [ -n "$E0" ] && { jexec r ifconfig $E0 destroy 2>/dev/null || ifconfig $E0 destroy 2>/dev/null; }
    jail -r r 2>/dev/null
    rm -rf $D $D-system
}
trap cleanup EXIT
kldload -n pf if_epair
E0=$(ifconfig epair create)
jail -c name=r persist vnet vnet.interface=$E0 path=/ host.hostname=r
jexec r ifconfig lo0 inet 127.0.0.1/8 up
jexec r ifconfig $E0 inet 10.99.3.1/24 up
printf 'anchor "titer"\npass all\n' > $D/pf.conf; jexec r pfctl -q -f $D/pf.conf; jexec r pfctl -q -e 2>/dev/null
J="env TITER_JOURNAL=$D/changes.json"
pass=0 fail=0
ck() { if [ "$2" = 1 ]; then pass=$((pass + 1)); echo "ok   $1"; else fail=$((fail + 1)); echo "FAIL $1"; sed 's/^/     /' $D/out 2>/dev/null | head -5; fi; }
rules() { jexec r pfctl -a titer -sr 2>/dev/null; }
held() { jexec r sockstat -4 -l -P tcp -p 8443 | grep -q ':8443 '; }
sys() { : > $D/out; jexec r $J "$T" system "$@" > $D/out 2>&1; }

cat > $D/hp.conf <<C
listen 0.0.0.0:299 transparent name=lan
firewall yes
firewall_interfaces $E0
firewall_ports 80
default allow
user titer
error_log stderr
C
# the state an earlier release left (a warning in 1.0.0-63, refused since): the journal's anchor of hp.conf, its
# rdr-to sending port 80 to 8443, hp.conf on 8443
hp_setup() {     # with KEEP=1 the journal's other changes stay (made before)
    [ "${KEEP:-}" = 1 ] || sys undo; sed -i '' 's/^listen 0.0.0.0:8443 /listen 0.0.0.0:299 /' $D/hp.conf
    sys apply -c $D/hp.conf || return 1
    rules | sed 's/ port 299$/ port 8443/; s/ port 299 / port 8443 /' > $D/hp8443.pf
    grep -q 'rdr-to 127.0.0.1 port 8443' $D/hp8443.pf && jexec r pfctl -q -a titer -f $D/hp8443.pf &&
        sed -i '' 's/^listen 0.0.0.0:299 /listen 0.0.0.0:8443 /' $D/hp.conf && rules | grep -q 'port 8443'
}
gone() { [ -z "$(rules)" ] && ! jexec r $J "$T" system status 2>/dev/null | grep -q 'pf anchor'; }
listen_on() {   # listen_on NAME CMD...: CMD in jail r in the background, waits (at most 10 s) for a listener on 8443
    n=$1; shift
    jexec r "$@" > $D/$n.log 2>&1 & echo $! > $D/$n.pid
    i=0; until held; do i=$((i + 1)); [ $i -lt 100 ] || return 1; sleep 0.1; done
}
stop_on() { [ -s $D/$1.pid ] && kill "$(cat $D/$1.pid)" 2>/dev/null; rm -f $D/$1.pid; i=0; while held && [ $i -lt 100 ]; do i=$((i + 1)); sleep 0.1; done; }
printf 'listen 0.0.0.0:8443 transparent name=inst\nuser root\nerror_log stderr\npid_file %s/inst.pidf\n' $D > $D/inst.conf

if hp_setup; then
    sys apply -c $D/hp.conf; rc=$?
    ck "a reload's apply refusing a listener on 8443: fails, the loaded firewall kept" \
        "$([ $rc != 0 ] && grep -q 'a port below 1024 is needed' $D/out && rules | grep -q 'port 8443' && echo 1)"
    sys apply --start -c $D/hp.conf; rc=$?
    ck "the start's apply (--start) refusing it: fails, takes the earlier firewall back" \
        "$([ $rc != 0 ] && grep -q 'sent connections to a port of 1024 or above.*: taken back' $D/out && gone && echo 1)"
else ck "the earlier release's state made" 0; fi
if hp_setup; then
    sys undo --low-port -c $D/hp.conf; rc=$?
    ck "undo --low-port -c of that titer.conf, no holder: status 0, taken back" "$([ $rc = 0 ] && gone && echo 1)"
else ck "the earlier release's state made (undo -c)" 0; fi
if hp_setup && listen_on inst "$T" -c $D/inst.conf; then
    sys undo --low-port; rc=$?
    ck "a running titer (own -c) holds tcp/8443: undo --low-port status 3, the redirect kept" \
        "$([ $rc = 3 ] && rules | grep -q 'rdr-to 127.0.0.1 port 8443' && echo 1)"
    stop_on inst
    sys undo --low-port; rc=$?
    ck "... that titer stopped: status 0, the redirect taken back" "$([ $rc = 0 ] && gone && echo 1)"
else ck "the earlier release's state with a running titer on 8443 made" 0; sed 's/^/     /' $D/inst.log | head -5; stop_on inst; fi
cp "$T" $D/bin/copy-of-titer
if hp_setup && listen_on cp $D/bin/copy-of-titer -c $D/inst.conf; then
    sys undo --low-port; rc=$?
    ck "a copy of titer under another path on 8443: not a running titer, taken back" "$([ $rc = 0 ] && gone && echo 1)"
else ck "the earlier release's state with a copy of titer made" 0; fi
stop_on cp
if hp_setup && listen_on nc nc -l 0.0.0.0 8443; then
    sys undo --low-port; rc=$?
    ck "another program (nc) on 8443: taken back" "$([ $rc = 0 ] && gone && echo 1)"
else ck "the earlier release's state with nc on 8443 made" 0; fi
stop_on nc
# a package upgrade renames the new binary over the old one: the titer still running has no path in
# kern.proc.pathname then, and is not taken for a running titer (Linux: /proc/PID/exe names "PATH (deleted)")
cp "$T" $D/bin/titer; cp "$T" $D/bin/titer.new
if hp_setup && listen_on up $D/bin/titer -c $D/inst.conf; then
    : > $D/out; jexec r $J $D/bin/titer system undo --low-port > $D/out 2>&1; rc=$?
    ck "the same binary under that path holds 8443: status 3, kept" "$([ $rc = 3 ] && rules | grep -q 'port 8443' && echo 1)"
    mv $D/bin/titer.new $D/bin/titer
    : > $D/out; jexec r $J $D/bin/titer system undo --low-port > $D/out 2>&1; rc=$?
    ck "... its binary replaced (rename over it): no path, status 0, taken back" "$([ $rc = 0 ] && gone && echo 1)"
else ck "the earlier release's state with a titer of $D/bin made" 0; fi
stop_on up
# a titer of another user than root and the service user on 8443 is not the service: its redirect taken back
#
mkdir -p $D/nb; chown nobody $D/nb
printf 'listen 0.0.0.0:8443 transparent name=nb\nerror_log stderr\npid_file %s/nb/p\n' $D > $D/nb.conf
nbstart() {
    jexec -U nobody r "$T" -c $D/nb.conf > $D/nb.log 2>&1 & echo $! > $D/nb.pid
    i=0; until held; do i=$((i + 1)); [ $i -lt 100 ] || return 1; sleep 0.1; done
}
if hp_setup && nbstart; then
    sys undo --low-port; rc=$?
    ck "a titer of user nobody holds 8443: not the service, status 0, taken back" "$([ $rc = 0 ] && gone && echo 1)"
else ck "the earlier release's state with a titer of nobody on 8443 made" 0; sed 's/^/     /' $D/nb.log | head -5; fi
stop_on nb
# the service's titer whose binary a package upgrade replaced: no path in kern.proc.pathname, but a child of
# titer-supervise (as the service user) under the daemon(8) of a pid file of root's in /var/run, as the rc script
# starts it: kept; the same chain with a pid file others may write: taken back
cc -O1 -DTITER_BIN="\"$D/bin/titer\"" -o $D/bin/titer-supervise "$top/src/supervise/titer-supervise.c" 2> $D/cc.log ||
    { ck "titer-supervise built for the test" 0; sed 's/^/     /' $D/cc.log | head -5; }
mkdir -p $D/sv; chown titer $D/sv
printf 'listen 0.0.0.0:8443 transparent name=sv\nerror_log stderr\npid_file %s/sv/p\n' $D > $D/sv.conf
svstart() {
    cp "$T" $D/bin/titer; cp "$T" $D/bin/titer.new
    jexec r daemon -f -u titer -P $PF $D/bin/titer-supervise -c $D/sv.conf
    i=0; until held; do i=$((i + 1)); [ $i -lt 100 ] || return 1; sleep 0.1; done
    cat $PF > $D/sv.pid
}
if hp_setup && svstart; then
    mv $D/bin/titer.new $D/bin/titer
    : > $D/out; jexec r $J $D/bin/titer system undo --low-port > $D/out 2>&1; rc=$?
    ck "the service's titer, its binary replaced, under titer-supervise and the rc daemon(8): status 3, kept" \
        "$([ $rc = 3 ] && rules | grep -q 'port 8443' && echo 1)"
    chmod 666 $PF
    : > $D/out; jexec r $J $D/bin/titer system undo --low-port > $D/out 2>&1; rc=$?
    ck "... the daemon's pid file writable by others: not the service's, status 0, taken back and said" \
        "$([ $rc = 0 ] && gone && grep -q 'replaced binary and is not a child' $D/out && echo 1)"
else ck "the earlier release's state with the service's titer under titer-supervise made" 0; fi
stop_on sv; rm -f $PF
# a running titer's dns listener on 8443 holds the port too (Linux reads tcp, tcp6, udp and udp6 alike)
printf 'listen 127.0.0.1:8443 dns name=d\nuser root\nerror_log stderr\npid_file %s/dns.pidf\n' $D > $D/dns.conf
udp() { jexec r sockstat -4 -l -P udp -p 8443 | grep -q ':8443 '; }
if hp_setup && { jexec r "$T" -c $D/dns.conf > $D/dns.log 2>&1 & echo $! > $D/dns.pid; } &&
    i=0 && until udp || [ $i -ge 100 ]; do i=$((i + 1)); sleep 0.1; done && udp; then
    # the redirect is tcp to 127.0.0.1: the dns listener's tcp socket there holds it, a udp one alone would not
    sys undo --low-port; rc=$?
    ck "a running titer's dns listener (tcp+udp) on 127.0.0.1:8443: status 3, kept" "$(held && [ $rc = 3 ] && rules | grep -q 'port 8443' && echo 1)"
else ck "the earlier release's state with a titer dns listener on 8443 made" 0; sed 's/^/     /' $D/dns.log | head -5; fi
stop_on dns
# a holder counts for the protocol, family and address of each redirect alone: a titer on tcp only
# leaves a udp redirect to the port bindable, one on 127.0.0.1 a redirect to 127.0.0.2; one of exactly the
# redirect's address keeps it
hp_redo() {     # hp_redo SED: the earlier release's anchor, edited by SED, loaded in place of the one hp_setup made
    hp_setup && sed "$1" $D/hp8443.pf > $D/hpx.pf && jexec r pfctl -q -a titer -f $D/hpx.pf
}
printf 'listen 127.0.0.1:8443 transparent name=lo4\nuser root\nerror_log stderr\npid_file %s/lo4.pidf\n' $D > $D/lo4.conf
if hp_redo '/rdr-to 127.0.0.1 port 8443/{p;s/proto tcp/proto udp/;s/ flags [^ ]*//;}' && rules | grep -q 'proto udp .*rdr-to 127.0.0.1 port 8443' &&
    listen_on inst "$T" -c $D/inst.conf; then
    sys undo --low-port; rc=$?
    ck "a titer on tcp/8443 alone, a udp rdr-to beside the tcp one: taken back, the udp one named" \
        "$([ $rc = 0 ] && gone && grep -q '(udp IPv4 127.0.0.1 port 8443)' $D/out && echo 1)"
else ck "the earlier release's state with a udp rdr-to and a titer on tcp/8443 made" 0; sed 's/^/     /' $D/inst.log | head -5; fi
stop_on inst
if hp_redo 's/rdr-to 127.0.0.1 port 8443/rdr-to 127.0.0.2 port 8443/' && rules | grep -q 'rdr-to 127.0.0.2 port 8443' &&
    listen_on lo4 "$T" -c $D/lo4.conf; then
    sys undo --low-port; rc=$?
    ck "a titer on 127.0.0.1:8443, the rdr-to 127.0.0.2 port 8443: another address, taken back" \
        "$([ $rc = 0 ] && gone && grep -q '(tcp IPv4 127.0.0.2 port 8443)' $D/out && echo 1)"
else ck "the earlier release's state with an rdr-to 127.0.0.2 made" 0; sed 's/^/     /' $D/lo4.log | head -5; fi
if hp_setup && { held || listen_on lo4 "$T" -c $D/lo4.conf; }; then
    sys undo --low-port; rc=$?
    ck "... the rdr-to 127.0.0.1 port 8443, the titer's own address: status 3, kept" \
        "$([ $rc = 3 ] && rules | grep -q 'rdr-to 127.0.0.1 port 8443' && echo 1)"
else ck "the earlier release's state with a titer on 127.0.0.1:8443 made" 0; sed 's/^/     /' $D/lo4.log | head -5; fi
stop_on lo4
# IPv6 and IPv4-mapped holders: titer binds `*:PORT` as one IPv6 socket without IPV6_V6ONLY (IPv4
# too, tcp46) and an explicit [::] or IPv6 address with it (IPv6 alone); a preloaded setsockopt of the test
# (SHIM_V6ONLY=0) lets a socket bind the mapped address ::ffff:127.0.0.1 (an IPv4 socket then). The rdr-to of IPv6 is
# the anchor's rule with inet6 and ::1
held6() { jexec r sockstat -l -P tcp -p 8443 | grep -q ':8443 '; }
listen6() {     # listen6 NAME CONF [SHIM]: titer of CONF in jail r, SHIM the forced IPV6_V6ONLY (none: titer's own)
    if [ -n "${3:-}" ]; then
        jexec r env LD_PRELOAD=$D/v6only.so SHIM_V6ONLY=$3 "$T" -c $2 > $D/$1.log 2>&1 & echo $! > $D/$1.pid
    else
        jexec r "$T" -c $2 > $D/$1.log 2>&1 & echo $! > $D/$1.pid
    fi
    i=0; until held6; do i=$((i + 1)); [ $i -lt 100 ] || return 1; sleep 0.1; done
}
stop6() { [ -s $D/$1.pid ] && kill "$(cat $D/$1.pid)" 2>/dev/null; rm -f $D/$1.pid; i=0; while held6 && [ $i -lt 100 ]; do i=$((i + 1)); sleep 0.1; done; }
cat > $D/v6only.c <<'SHIM'
#include <dlfcn.h>
#include <stdlib.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>
int setsockopt(int s, int level, int name, const void *v, socklen_t len)
{
    static int (*real)(int, int, int, const void *, socklen_t);
    if (!real)
        real = (int (*)(int, int, int, const void *, socklen_t))dlsym(RTLD_NEXT, "setsockopt");
    const char *f = getenv("SHIM_V6ONLY");
    if (f && level == IPPROTO_IPV6 && name == IPV6_V6ONLY) {
        int on = *f == '1';
        return real(s, level, name, &on, sizeof on);
    }
    return real(s, level, name, v, len);
}
SHIM
cc -shared -fPIC -o $D/v6only.so $D/v6only.c 2> $D/cc6.log || { ck "the setsockopt shim built" 0; sed 's/^/     /' $D/cc6.log | head -3; }
printf 'listen *:8443 transparent name=dual\nuser root\nerror_log stderr\npid_file %s/dual.pidf\n' $D > $D/dual.conf
printf 'listen [::]:8443 transparent name=any6\nuser root\nerror_log stderr\npid_file %s/any6.pidf\n' $D > $D/any6.conf
printf 'listen [::1]:8443 transparent name=lo6\nuser root\nerror_log stderr\npid_file %s/lo6.pidf\n' $D > $D/lo6.conf
printf 'listen [::ffff:127.0.0.1]:8443 transparent name=map\nuser root\nerror_log stderr\npid_file %s/map.pidf\n' $D > $D/map.conf
V6='s/ inet proto / inet6 proto /;s/rdr-to 127.0.0.1 port 8443/rdr-to ::1 port 8443/'
BOTH="/rdr-to 127.0.0.1 port 8443/{p;$V6;}"
six() {         # six NAME CONF SHIM ANCHOR-SED EXPECT LABEL: the anchor edited by ANCHOR-SED ('' as hp_setup made it)
    if { [ -z "$4" ] && hp_setup || hp_redo "$4"; } && listen6 "$1" "$2" "$3"; then
        sys undo --low-port; rc=$?
        if [ "$5" = kept ]; then ck "$6: status 3, kept" "$([ $rc = 3 ] && rules | grep -q 'port 8443' && echo 1)"
        else ck "$6: status 0, taken back" "$([ $rc = 0 ] && gone && echo 1)"; fi
    else ck "the earlier release's state for: $6" 0; sed 's/^/     /' $D/$1.log | head -5; fi
    stop6 "$1"
}
dual46() { jexec r netstat -an -p tcp | grep -q '^tcp46 .*\.8443 .*LISTEN'; }
six dual $D/dual.conf "" "" kept "IPv4 rdr-to 127.0.0.1, titer on *:8443 (tcp46: IPV6_V6ONLY off)"
six any6 $D/any6.conf "" "" back "IPv4 rdr-to 127.0.0.1, titer on [::]:8443 (IPV6_V6ONLY on)"
six lo6 $D/lo6.conf "" "" back "IPv4 rdr-to 127.0.0.1, titer on [::1]:8443"
six map $D/map.conf 0 "" kept "IPv4 rdr-to 127.0.0.1, titer on the mapped ::ffff:127.0.0.1 (an IPv4 socket)"
six dual $D/dual.conf "" "$V6" kept "IPv6 rdr-to ::1, titer on *:8443"
six any6 $D/any6.conf "" "$V6" kept "IPv6 rdr-to ::1, titer on [::]:8443"
six lo6 $D/lo6.conf "" "$V6" kept "IPv6 rdr-to ::1, titer on [::1]:8443"
six lo4 $D/lo4.conf "" "$V6" back "IPv6 rdr-to ::1, titer on 127.0.0.1:8443"
six dual $D/dual.conf "" "$BOTH" kept "rdr-to 127.0.0.1 and ::1, titer on *:8443"
six any6 $D/any6.conf "" "$BOTH" back "rdr-to 127.0.0.1 and ::1, titer on [::]:8443 (IPv4 unserved)"
if listen6 dual $D/dual.conf; then
    ck "the control: titer's *:8443 is tcp46 and [::]:8443 is not" "$(dual46 && echo 1)"; stop6 dual
    listen6 any6 $D/any6.conf && ck "... [::]:8443 is tcp6 alone" "$(! dual46 && echo 1)"; stop6 any6
fi
# a local user's 300 sockets on the port (SO_REUSEPORT, by python3 where it is installed): every one is looked at, the
# redirect taken back; no limit of the sockets read makes it a state that cannot be told
if command -v python3 > /dev/null; then
    rm -f $D/rp.ready
    if hp_setup && listen_on rp python3 -c 'import socket,sys,time
l=[]
for i in range(300):
    s=socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1); s.bind(("0.0.0.0", 8443)); s.listen(); l.append(s)
open(sys.argv[1], "w").close()
time.sleep(60)' $D/rp.ready && i=0 && until [ -e $D/rp.ready ] || [ $i -ge 100 ]; do i=$((i + 1)); sleep 0.1; done &&
        [ "$(jexec r sockstat -4 -l -P tcp -p 8443 | grep -c ':8443 ')" -ge 300 ]; then
        sys undo --low-port; rc=$?
        ck "300 sockets of another program on 8443: status 0, the redirect taken back" "$([ $rc = 0 ] && gone && echo 1)"
    else ck "the earlier release's state with 300 sockets on 8443 made" 0; sed 's/^/     /' $D/rp.log | head -5; fi
    stop_on rp
fi
# the anchor belongs to one configuration: another one's changes (its forwarding sysctl alone) stay when the anchor's
# configuration is taken back
printf 'listen 127.0.0.1:3910 proxy name=p\nforwarding ipv4\nuser titer\nerror_log stderr\n' > $D/fwd.conf
# the forwarding's titer.conf is the journal's first, so that it is judged before the anchor's is taken back
sys undo; jexec r sysctl -q net.inet.ip.forwarding=0 > /dev/null
if sys apply -c $D/fwd.conf && KEEP=1 hp_setup; then
    sys undo --low-port; rc=$?
    ck "another titer.conf's forwarding beside that anchor: the anchor's titer.conf alone taken back" \
        "$([ $rc = 0 ] && [ -z "$(rules)" ] && [ "$(jexec r sysctl -n net.inet.ip.forwarding)" = 1 ] && jexec r $J "$T" system status 2>/dev/null | grep -q 'net.inet.ip.forwarding' && echo 1)"
else ck "the earlier release's state beside a forwarding-only titer.conf made" 0; fi
sys undo
sed -i '' 's/^listen 0.0.0.0:8443 /listen 0.0.0.0:299 /' $D/hp.conf
sys apply -c $D/hp.conf
sys undo --low-port -c $D/hp.conf; rc=$?
ck "a titer.conf on port 299, its firewall loaded: undo --low-port status 3, nothing taken back" \
    "$([ $rc = 3 ] && rules | grep -q 'rdr-to 127.0.0.1 port 299' && echo 1)"
sys undo
echo "test_lowport: $pass passed, $fail failed"
[ "$fail" = 0 ]
