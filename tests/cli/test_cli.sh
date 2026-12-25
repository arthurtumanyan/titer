#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
# Command-line behaviour of the titer binary: options, exit codes, messages,
# and the shipped examples. usage: tests/cli/test_cli.sh [path/to/titer]
# proves: F-CLI F-LICENCES F-EXAMPLES F-CFG-ERRORS F-CFG-DIRECTIVES F-MATCH F-PROXY-UNSUPPORTED F-PROXY-SHUTDOWN F-PROXY-LIMITS
set -u
T=${1:-./titer}
pass=0 fail=0
tmp=$(mktemp -d)
# the C library's texts (glibc "Address already in use", musl "Address in use")
INUSE=$(python3 -c 'import errno, os; print(os.strerror(errno.EADDRINUSE))')
EMFILE=$(python3 -c 'import errno, os; print(os.strerror(errno.EMFILE))')   # "Too many open files"
trap 'rm -rf "$tmp"' EXIT
# the system: Linux, FreeBSD or OpenBSD, where a check that reads Linux interfaces (/proc, prlimit) has a FreeBSD form
# (procstat, limits, ps) or an OpenBSD form (ulimit in a subshell, ps, the warning titer writes) or, when the behaviour
# is Linux only, is skipped with the reason printed
OS=$(uname -s)
skip() { echo "skip ($OS): $*"; }

# expect EXIT_CODE PATTERN -- command...   (PATTERN is a fixed string expected in stdout+stderr)
expect() {
    local code=$1 pat=$2; shift 3
    local out rc
    out=$("$@" 2>&1); rc=$?
    if [ "$rc" -eq "$code" ] && [[ "$out" == *"$pat"* ]]; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1))
        printf 'FAIL: %s\n  exit %s (want %s)\n  output: %s\n  want text: %s\n' "$*" "$rc" "$code" "$out" "$pat"
    fi
}

# running and stop_titer: the stop of a background titer, bounded
. "$(dirname "$0")/stop_titer.sh"

expect 0 "titer 1.0.0" -- "$T" -V
expect 0 "titer 1.0.0" -- "$T" --version
expect 0 "usage:" -- "$T" -h
expect 0 "--test" -- "$T" --help
# the command titer -h names for the system changes: --help and -h without a subcommand are its usage, exit 0
expect 0 "usage: titer system show|apply" -- "$T" system --help
expect 0 "usage: titer system show|apply" -- "$T" system -h
expect 2 "usage: titer system show|apply" -- "$T" system
expect 2 "usage:" -- "$T" -x
expect 2 "unexpected argument 'extra'" -- "$T" -t extra
expect 2 "usage:" -- "$T" -c
expect 1 "/nonexistent/titer.conf: No such file or directory" -- "$T" -t -c /nonexistent/titer.conf

# --licences (and --licenses): LICENSE, an empty line and THIRD-PARTY-NOTICES byte for byte, exit 0; the texts
# built into the binary, so a binary on its own carries them; a failed write is exit 1 (F-LICENCES)
{ cat LICENSE; echo; cat THIRD-PARTY-NOTICES; } > "$tmp/licences.want"
for opt in --licences --licenses; do
    if "$T" $opt > "$tmp/licences.got" 2> "$tmp/licences.err" && cmp -s "$tmp/licences.want" "$tmp/licences.got" \
            && [ ! -s "$tmp/licences.err" ]; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1)); echo "FAIL: titer $opt does not print LICENSE and THIRD-PARTY-NOTICES byte for byte"
    fi
done
expect 0 "GNU AFFERO GENERAL PUBLIC LICENSE" -- "$T" --licences
expect 0 "JA4 TLS client fingerprint" -- "$T" --licences
expect 0 "--licences" -- "$T" -h
if [ -w /dev/full ]; then
    expect 1 "titer: --licences:" -- sh -c "\"\$0\" --licences > /dev/full" "$T"
fi

# the shipped examples are valid
# FreeBSD: mark is the routing table (FIB) of the connection and a mark past net.fibs is refused when the rules are
# read; the examples' 'mark 0x2' needs net.fibs 3 or more (a boot-time tunable, raised by the administrator, not by
# this test). With fewer FIBs each check of an example with a mark checks that refusal instead, at its line.
FIBS=
if [ "$OS" = FreeBSD ] && [ "$(sysctl -n net.fibs)" -lt 3 ]; then
    FIBS=$(sysctl -n net.fibs)
    skip "the checks of examples/titer.conf, gateway.conf and quic.conf (mark 0x2) check the refusal of mark 2: net.fibs is $FIBS, 3 or more runs them (sysctl net.fibs=3)"
fi
# exmark FILE:LINE CODE PATTERN -- command...: expect, or with too few FIBs the refusal of the mark at FILE:LINE
exmark() {
    local at=$1; shift
    if [ -n "$FIBS" ]; then
        shift 2
        expect 1 "titer: $at: mark 2: on FreeBSD mark is the routing table (FIB) of the connection, and this system has $FIBS (net.fibs; 0 to $((FIBS - 1)))" "$@"
    else
        expect "$@"
    fi
}
exmark examples/rules.conf:4 0 "configuration examples/titer.conf is valid: 3 listener(s), 9 rule(s) from 1 file(s)" -- "$T" -t -c examples/titer.conf

# rules path relative to the configuration file
mkdir -p "$tmp/etc"
printf 'listen 127.0.0.1:8443 transparent\nrules r.conf\n' > "$tmp/etc/titer.conf"
printf '* -> allow\nhost a.example -> deny\n' > "$tmp/etc/r.conf"
expect 0 "2 rule(s) from 1 file(s)" -- "$T" -t -c "$tmp/etc/titer.conf"
expect 0 "valid" -- "$T" --test --config "$tmp/etc/titer.conf"

# errors carry file and line
printf 'listen 127.0.0.1:8443 transparent\nworkers many\n' > "$tmp/bad.conf"
expect 1 "$tmp/bad.conf:2: workers: expected auto or 1-1024" -- "$T" -t -c "$tmp/bad.conf"
printf 'listen 127.0.0.1:8443 transparent\nrules r.conf\n' > "$tmp/etc/titer.conf"
printf '* -> allow\n\nhost a..b -> deny\n' > "$tmp/etc/r.conf"
expect 1 "$tmp/etc/r.conf:3: host pattern 'a..b' is not a valid hostname" -- "$T" -t -c "$tmp/etc/titer.conf"
printf 'listen 127.0.0.1:8443 transparent\nrules missing.conf\n' > "$tmp/etc/titer.conf"
expect 1 "$tmp/etc/missing.conf: No such file or directory" -- "$T" -t -c "$tmp/etc/titer.conf"
# binary junk is refused, not half-read
printf 'listen 127.0.0.1:8443 transparent\0\n' > "$tmp/nul.conf"
expect 1 "contains a NUL byte" -- "$T" -t -c "$tmp/nul.conf"
# several rule files are read in order: first file's rule wins
printf 'listen 127.0.0.1:8443 transparent\nrules one.conf\nrules two.conf\n' > "$tmp/etc/titer.conf"
printf 'host a.example -> deny\n' > "$tmp/etc/one.conf"
printf 'host a.example -> allow\nhost b.example -> allow\n' > "$tmp/etc/two.conf"
expect 0 "3 rule(s) from 2 file(s)" -- "$T" -t -c "$tmp/etc/titer.conf"
# host lists: a file and a directory, relative to the configuration file; counted by -t, used by --match
mkdir -p "$tmp/etc/bl"
printf '0.0.0.0 ads.example\n0.0.0.0 bad!name\n' > "$tmp/etc/ads.txt"
printf '||track.example^\n' > "$tmp/etc/bl/a.txt"
printf '.cdn.example\n' > "$tmp/etc/bl/b.txt"
printf 'ignored.example\n' > "$tmp/etc/bl/.hidden"
printf 'listen 127.0.0.1:8443 transparent\nlist ads ads.txt format hosts\nlist more bl\nrules l.conf\n' > "$tmp/etc/lists.conf"
printf 'hostlist ads,more -> deny\n* -> allow\n' > "$tmp/etc/l.conf"
expect 0 "2 list(s) with 3 name(s)" -- "$T" -t -c "$tmp/etc/lists.conf"
expect 0 "list ads: 1 name(s) from 1 file(s), 1 line(s) skipped (first: $tmp/etc/ads.txt:2: not a valid host name)" -- "$T" -t -c "$tmp/etc/lists.conf"
expect 0 "rule 1 (" -- "$T" -c "$tmp/etc/lists.conf" -m "host x.track.example"
expect 0 "rule 2 (" -- "$T" -c "$tmp/etc/lists.conf" -m "host ignored.example"
expect 0 "rule 2 (" -- "$T" -c "$tmp/etc/lists.conf" -m "host x.ads.example"
# an empty list directory is an empty list; directories inside one are not read; a skipped line is
# reported for the first file that has one
mkdir -p "$tmp/etc/empty" "$tmp/etc/two/sub"
printf 'deep.example\n' > "$tmp/etc/two/sub/x.txt"
printf 'a.example\nbad name\n' > "$tmp/etc/two/1.txt"
printf 'also bad\nb.example\n' > "$tmp/etc/two/2.txt"
printf 'listen 127.0.0.1:8443 transparent\nlist e empty\nlist t two format plain\nrules l2.conf\n' > "$tmp/etc/lists4.conf"
printf 'hostlist e,t -> deny\n' > "$tmp/etc/l2.conf"
expect 0 "list e: 0 name(s) from 0 file(s)" -- "$T" -t -c "$tmp/etc/lists4.conf"
expect 0 "list t: 2 name(s) from 2 file(s), 2 line(s) skipped (first: $tmp/etc/two/1.txt:2: more than one word)" -- "$T" -t -c "$tmp/etc/lists4.conf"
expect 0 "no rule matched" -- "$T" -c "$tmp/etc/lists4.conf" -m "host deep.example"
printf 'listen 127.0.0.1:8443 transparent\nlist ads nothere.txt\nrules l.conf\n' > "$tmp/etc/lists2.conf"
expect 1 "titer: list ads: $tmp/etc/nothere.txt: No such file or directory" -- "$T" -t -c "$tmp/etc/lists2.conf"
printf 'listen 127.0.0.1:8443 transparent\nrules l.conf\n' > "$tmp/etc/lists3.conf"
expect 1 "l.conf:1: unknown list 'ads'" -- "$T" -t -c "$tmp/etc/lists3.conf"
# a directory or device instead of a file
expect 1 "titer: $tmp: not a regular file" -- "$T" -t -c "$tmp"
expect 1 "titer: /dev/null: not a regular file" -- "$T" -t -c /dev/null

# --match: the deciding rule with position, origin and actions, or the default
exmark examples/rules.conf:4 0 "rule 1 (examples/rules.conf:4): mark 0x2" -- "$T" -c examples/titer.conf --match "host www.netflix.com"
exmark examples/rules.conf:4 0 "rule 3 (examples/rules.conf:10): deny" -- "$T" -c examples/titer.conf -m "host www.tiktok.com client 192.168.2.9 time tue 08:00"
exmark examples/rules.conf:4 0 "rule 9 (examples/rules.conf:24): allow" -- "$T" -c examples/titer.conf -m "host www.tiktok.com client 192.168.2.9 time tue 15:00"
exmark examples/rules.conf:4 0 "rule 6 (examples/rules.conf:19): upstream 10.0.0.10:443,10.0.0.11:443 lb leastconn" -- "$T" -c examples/titer.conf -m "listener public host www.example.com"
# the example configurations of examples/README.md: each one is valid, and a rule of each decides as its comment says
exmark examples/gateway.rules:17 0 "configuration examples/gateway.conf is valid: 3 listener(s), 14 rule(s) from 1 file(s), 2 list(s) with 4 name(s)" -- "$T" -t -c examples/gateway.conf
exmark examples/gateway.rules:17 0 "rule 1 (examples/gateway.rules:4): deny reset" -- "$T" -c examples/gateway.conf -m "host ads.example"
exmark examples/gateway.rules:17 0 "rule 12 (examples/gateway.rules:28): deny" -- "$T" -c examples/gateway.conf -m "listener guests proto udp host x.example"
expect 0 "configuration examples/reverse.conf is valid: 5 listener(s), 11 rule(s) from 1 file(s)" -- "$T" -t -c examples/reverse.conf
expect 0 "rule 2 (examples/reverse.rules:6): upstream 10.0.2.10:443@3,10.0.2.11:443@1 lb weighted" -- "$T" -c examples/reverse.conf -m "listener public host shop.example.com"
expect 0 "configuration examples/dns.conf is valid: 5 listener(s), 6 rule(s) from 1 file(s), 1 list(s) with 2 name(s)" -- "$T" -t -c examples/dns.conf
expect 0 "rule 1 (examples/dns.rules:6): deny" -- "$T" -c examples/dns.conf -m "listener lan host ads.example"
expect 0 "no rule of dns listener lan matched: forwarded to dns_upstream" -- "$T" -c examples/dns.conf -m "listener lan host example.org"
exmark examples/quic.rules:9 0 "configuration examples/quic.conf is valid: 3 listener(s), 5 rule(s) from 1 file(s)" -- "$T" -t -c examples/quic.conf
exmark examples/quic.rules:9 0 "rule 1 (examples/quic.rules:5): deny" -- "$T" -c examples/quic.conf -m "proto quic host rr1.googlevideo.com"
# git keeps no modes but the executable bit: a checkout made with umask 002 has group-writable pages, which titer
# refuses as deny_page, error_page, auth_page and limit_page (that refusal is tested in tests/unit/test_denypage.c)
chmod go-w examples/pages/*.html
expect 0 "configuration examples/forward.conf is valid: 4 listener(s), 7 rule(s) from 1 file(s)" -- "$T" -t -c examples/forward.conf
expect 0 "rule 4 (examples/forward.rules:12): ratelimit 2097152B per client header anonymous" -- "$T" -c examples/forward.conf -m "listener remote proto http host a.example"
# the users file is found next to the configuration from any directory (the other examples only name files by rules and list)
expect 0 "configuration $PWD/examples/forward.conf is valid" -- bash -c "cd / && exec '$(realpath "$T")' -t -c '$PWD/examples/forward.conf'"
# sources.conf names network sources: checked with local copies
printf '||ads.example^\n' > "$tmp/blocked"; printf 'ok.example\n' > "$tmp/allowed"
sed -e "s#^rules redis:.*#rules $PWD/examples/sources.rules#" -e "s#^list blocked riak:.*#list blocked $tmp/blocked format filter#" \
    -e "s#^list allowed redis:.*#list allowed $tmp/allowed format plain#" examples/sources.conf > "$tmp/sources.conf"
expect 0 "is valid: 1 listener(s), 3 rule(s) from 1 file(s), 2 list(s) with 2 name(s)" -- "$T" -t -c "$tmp/sources.conf"
# elite and the two ends of a chain
expect 0 "configuration examples/elite.conf is valid: 2 listener(s), 2 rule(s) from 1 file(s)" -- "$T" -t -c examples/elite.conf
expect 0 "rule 2 (examples/elite.rules:7): header anonymous" -- "$T" -c examples/elite.conf -m "client 192.168.1.5 host www.private.example proto http"
expect 0 "configuration examples/chain-edge.conf is valid: 2 listener(s), 2 rule(s) from 1 file(s)" -- "$T" -t -c examples/chain-edge.conf
expect 0 "rule 1 (examples/chain-edge.rules:4): via http://10.0.0.3:3910" -- "$T" -c examples/chain-edge.conf -m "host git.corp.example"
expect 0 "configuration examples/chain-hq.conf is valid: 1 listener(s), 3 rule(s) from 1 file(s)" -- "$T" -t -c examples/chain-hq.conf
expect 0 "rule 1 (examples/chain-hq.rules:4): via socks5://10.0.0.5:1080" -- "$T" -c examples/chain-hq.conf -m "listener branches host a.partner.example"
printf 'listen 127.0.0.1:8443 transparent
rules r.conf
default deny
' > "$tmp/etc/titer.conf"
printf 'host a.example -> allow
' > "$tmp/etc/r.conf"
expect 0 "no rule matched: default deny" -- "$T" -c "$tmp/etc/titer.conf" -m "host b.example"
expect 0 "rule 1 ($tmp/etc/r.conf:1): allow" -- "$T" -c "$tmp/etc/titer.conf" -m "host A.Example."
expect 2 "titer: --match: unknown fact 'colour'" -- "$T" -c "$tmp/etc/titer.conf" -m "colour red"
expect 2 "titer: --match: time: expected e.g. 'wed 10:00'" -- "$T" -c "$tmp/etc/titer.conf" -m "time someday 10:00"
expect 1 "titer: $tmp/bad.conf:2:" -- "$T" -c "$tmp/bad.conf" -m "host a"
expect 2 "usage:" -- "$T" -m

# what titer cannot carry out is refused at start, never silently left out
# hold: a helper that keeps a port of 127.0.0.1 bound (and listening with "listen") until killed or until
# this script is gone, and writes the port to a file; the port in $held, the helper's pid in $holder.
hold() {
    local f="$tmp/held.$RANDOM"
    if [ "$OS" = OpenBSD ] && [ "$1" = reserve ]; then
        # OpenBSD shares an address and port only between sockets that all set SO_REUSEPORT, which the listeners of titer
        # do not (one socket that every worker waits on): a held port would refuse titer itself, in place of the admin,
        # admin_socket or pid_file error a check wants. The port is picked from the range the kernel does not hand out
        # to connections without a port of their own (49152-65535), found free, and left free; the helper only stays
        # for the pid that the traps below kill.
        python3 -c 'import os,random,socket,sys,time
ppid = os.getppid()
while True:
    port, s = random.randint(49152, 65535), socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try: s.bind(("127.0.0.1", port))
    except OSError: continue
    finally: s.close()
    break
open(sys.argv[1] + ".new", "w").write(str(port))
os.rename(sys.argv[1] + ".new", sys.argv[1])
while os.getppid() == ppid:
    time.sleep(0.2)' "$f" &
        holder=$!
        held=
        for _ in $(seq 100); do [ -s "$f" ] && held=$(cat "$f") && break; sleep 0.05; done
        return
    fi
    python3 -c 'import os,socket,sys,time
ppid, s = os.getppid(), socket.socket()
if sys.argv[2] == "reserve":
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
# FreeBSD shares an address and port only between sockets that all set the same SO_REUSEPORT or SO_REUSEPORT_LB
# (titer: SO_REUSEPORT_LB, its dns listener: SO_REUSEADDR alone); the port is held there on the wildcard address,
# which a bind of 127.0.0.1 with SO_REUSEADDR (each listener of titer) passes and one without (another program) does not
s.bind(("0.0.0.0" if sys.argv[2] == "reserve" and sys.platform.startswith("freebsd") else "127.0.0.1", 0))
if sys.argv[2] == "listen":
    s.listen()
open(sys.argv[1] + ".new", "w").write(str(s.getsockname()[1]))
os.rename(sys.argv[1] + ".new", sys.argv[1])
while os.getppid() == ppid:
    time.sleep(0.2)' "$f" "$1" &
    holder=$!
    held=
    for _ in $(seq 100); do [ -s "$f" ] && held=$(cat "$f") && break; sleep 0.05; done
}
# the port of this run stays bound (SO_REUSEPORT and SO_REUSEADDR, not listening) while the script
# runs: no other program takes it between the titers started on it, which share it (their listeners
# SO_REUSEPORT of the same user, the dns listener's TCP socket SO_REUSEADDR next to one not listening; FreeBSD: the
# wildcard address held, see hold)
hold reserve
port=$held resv=$holder
trap 'kill "$resv" 2>/dev/null; rm -rf "$tmp"' EXIT
printf 'listen 127.0.0.1:%s transparent\nrules r.conf\n' "$port" > "$tmp/etc/titer.conf"
# tproxy needs CAP_NET_ADMIN; started without it, titer says so instead of failing later
printf 'listen 127.0.0.1:%s tproxy\n' "$port" > "$tmp/tp.conf"
# (the kernel takes CAP_NET_RAW for IP_TRANSPARENT as well: root in a container has it, then this is skipped)
if [ "$OS" != Linux ]; then
    skip "tproxy without CAP_NET_ADMIN: Linux only (IP_TRANSPARENT); a tproxy listener elsewhere is an ordinary socket that pf sends the connections to"
elif capeff=$(sed -n 's/^CapEff:[[:space:]]*//p' /proc/self/status); [ $(( 0x${capeff:-0} >> 12 & 3 )) -eq 0 ]; then
    expect 1 "titer: listen 127.0.0.1:$port: tproxy needs CAP_NET_ADMIN (IP_TRANSPARENT)" -- timeout 5 "$T" -c "$tmp/tp.conf"
else
    echo "skip tproxy without CAP_NET_ADMIN: this process has CAP_NET_ADMIN or CAP_NET_RAW"
fi
printf 'listen 127.0.0.1:%s transparent keep_client_ip\n' "$port" > "$tmp/kc.conf"
expect 1 "keep_client_ip needs listen mode tproxy or quic" -- "$T" -t -c "$tmp/kc.conf"
# user: checked before anything opens (the switch itself: tests/integ/test_hardening.py)
printf 'listen 127.0.0.1:%s transparent\nuser no-such-user-x\n' "$port" > "$tmp/user.conf"
expect 1 "titer: user no-such-user-x does not exist" -- "$T" -t -c "$tmp/user.conf"
if [ "$(id -u)" != 0 ] && [ "$(id -un)" != nobody ]; then
    printf 'listen 127.0.0.1:%s transparent\nuser nobody\n' "$port" > "$tmp/user.conf"
    expect 1 "titer: user nobody: titer runs as uid $(id -u) and can switch to another user only as root" -- timeout 5 "$T" -c "$tmp/user.conf"
    printf 'listen 127.0.0.1:%s transparent\nuser %s\n' "$port" "$(id -un)" > "$tmp/user.conf"
    expect 0 "valid" -- "$T" -t -c "$tmp/user.conf"
fi

# admin endpoint and control socket: start errors (proves: F-ADMIN F-CTL)
printf 'listen 127.0.0.1:%s transparent\nadmin 127.0.0.1:%s\n' "$port" "$port" > "$tmp/f.conf"
expect 1 "titer: admin 127.0.0.1:$port: $INUSE" -- timeout 5 "$T" -c "$tmp/f.conf"
echo keep > "$tmp/notsock"
# an admin endpoint without a login is warned about on loopback too (every local user reaches it), unless
# 'admin_users none' says so
printf 'listen 127.0.0.1:%s transparent\nadmin 127.0.0.1:%s\n' "$port" "$port" > "$tmp/f.conf"
expect 0 "titer: warning: admin 127.0.0.1:$port has no admin_users: every local user (loopback is open to all of them) can read the statistics" -- "$T" -t -c "$tmp/f.conf"
printf 'admin_users none\n' >> "$tmp/f.conf"
out=$("$T" -t -c "$tmp/f.conf" 2>&1); rc=$?
if [ "$rc" -eq 0 ] && [[ "$out" != *warning* ]]; then pass=$((pass + 1)); else fail=$((fail + 1)); printf 'FAIL: admin_users none still warns: %s\n' "$out"; fi
printf 'listen 127.0.0.1:%s transparent\nadmin_socket %s\n' "$port" "$tmp/notsock" > "$tmp/f.conf"
expect 1 "titer: admin_socket $tmp/notsock: exists and is not a socket" -- timeout 5 "$T" -c "$tmp/f.conf"
expect 0 "" -- grep -qx keep "$tmp/notsock"
printf 'listen 127.0.0.1:%s transparent\nadmin_socket %s\n' "$port" "$tmp/nodir/ctl.sock" > "$tmp/f.conf"
expect 1 "titer: admin_socket $tmp/nodir/ctl.sock: No such file or directory" -- timeout 5 "$T" -c "$tmp/f.conf"
# explicit proxy: never an open proxy by accident (proves: F-HTTPPROXY)
printf 'listen 0.0.0.0:%s proxy\n' "$port" > "$tmp/f.conf"
expect 1 "would be an open proxy; set proxy_users, or 'open_proxy yes'" -- "$T" -t -c "$tmp/f.conf"
printf 'listen [::]:%s proxy\n' "$port" > "$tmp/f.conf"
expect 1 "would be an open proxy" -- "$T" -t -c "$tmp/f.conf"
printf 'listen 0.0.0.0:%s proxy\nopen_proxy yes\n' "$port" > "$tmp/f.conf"
expect 0 "is valid" -- "$T" -t -c "$tmp/f.conf"
for a in 127.0.0.1 10.1.2.3 172.16.0.1 172.31.255.254 192.168.0.1 169.254.1.1 '[::1]' '[fd00::1]' '[fe80::1]'; do
    printf 'listen %s:%s proxy\n' "$a" "$port" > "$tmp/f.conf"
    expect 0 "is valid" -- "$T" -t -c "$tmp/f.conf"
done
for a in 172.32.0.1 172.15.255.255 11.0.0.1 192.169.0.1 '[fc00::1]x' '[2001:db8::1]' '[2a80::1]' '[fe00::1]' '[fec0::1]'; do
    printf 'listen %s:%s proxy\n' "$a" "$port" > "$tmp/f.conf"
    out=$("$T" -t -c "$tmp/f.conf" 2>&1)
    [[ $out == *"open proxy"* || $out == *"expected IP:PORT"* ]] && pass=$((pass + 1)) ||
        { fail=$((fail + 1)); printf 'FAIL: listen %s proxy: %s\n' "$a" "$out"; }
done
printf 'alice:x\nbroken\n' > "$tmp/users"
printf 'listen 0.0.0.0:%s proxy\nproxy_users %s\n' "$port" "$tmp/users" > "$tmp/f.conf"
expect 1 "$tmp/users:2: expected user:password" -- "$T" -t -c "$tmp/f.conf"
printf 'listen 0.0.0.0:%s proxy\nopen_proxy maybe\n' "$port" > "$tmp/f.conf"
expect 1 "open_proxy: expected yes or no" -- "$T" -t -c "$tmp/f.conf"
# dns listeners: titer is not its own upstream, and --match decides as the listener does (proves: F-DNS)
printf 'listen 127.0.0.1:%s dns name=d\ndns_upstream 127.0.0.1:%s\n' "$port" "$port" > "$tmp/f.conf"
expect 1 "dns_upstream 127.0.0.1:$port is titer's own dns listener: queries would loop" -- "$T" -t -c "$tmp/f.conf"
printf 'listener d host a.test -> deny\n* -> allow\n' > "$tmp/d.rules"
printf 'listen 127.0.0.1:%s dns name=d\nlisten 127.0.0.1:%s sni name=s\ndns_upstream 10.0.0.53\nrules %s\n' \
    "$port" "$port" "$tmp/d.rules" > "$tmp/f.conf"
expect 0 "is valid" -- "$T" -t -c "$tmp/f.conf"
expect 0 "rule 1 (" -- "$T" -c "$tmp/f.conf" --match "listener d host a.test"
expect 0 "no rule of dns listener d matched: forwarded to dns_upstream" -- "$T" -c "$tmp/f.conf" --match "listener d host b.test"
expect 0 "rule 2 (" -- "$T" -c "$tmp/f.conf" --match "listener s host b.test"
# titerctl: the same program under that name
ln -s "$(realpath "$T")" "$tmp/titerctl"
expect 2 "usage: titerctl" -- "$tmp/titerctl"
expect 0 "usage: titerctl" -- "$tmp/titerctl" -h
expect 2 "titerctl: $tmp/none.sock: No such file or directory (is titer running with admin_socket $tmp/none.sock?)" -- "$tmp/titerctl" -s "$tmp/none.sock" stats
printf 'listen 127.0.0.1:%s transparent\n' "$port" > "$tmp/f.conf"
# exit status 3: told apart from 2, so that the service files reload by SIGHUP instead
expect 3 "titerctl: $tmp/f.conf has no admin_socket" -- "$tmp/titerctl" -c "$tmp/f.conf" stats
expect 2 "titerctl: socket path too long: /$(printf 's%.0s' $(seq 107))" -- "$tmp/titerctl" -s "/$(printf 's%.0s' $(seq 107))" stats
# (OpenBSD's head has no -c: dd gives the 9000 bytes)
if [ "$OS" = OpenBSD ]; then LONGARG=$(dd if=/dev/zero bs=9000 count=1 2> /dev/null | tr '\0' x)
else LONGARG=$(head -c 9000 /dev/zero | tr '\0' x); fi
expect 2 "longer than 8190 bytes" -- "$tmp/titerctl" -s "$tmp/none.sock" rules add "$LONGARG"
# 'bind classifier' without a classifier: refused at start (-t accepts it: the rule is valid)
printf 'listen 127.0.0.1:%s transparent\nrules r.conf\n' "$port" > "$tmp/etc/titer.conf"
printf 'host a.example -> bind classifier\n' > "$tmp/etc/r.conf"
expect 0 "valid" -- "$T" -t -c "$tmp/etc/titer.conf"
expect 1 "r.conf:1: 'bind classifier' needs a classifier" -- timeout 5 "$T" -c "$tmp/etc/titer.conf"
expect 0 "bind classifier" -- "$T" -c "$tmp/etc/titer.conf" -m "host a.example"
# host names in upstream lists and via proxies are resolved per connection (proves: F-RESOLVE)
for act in "via http://a:1" "upstream backend.example:443" "upstream 10.0.0.1:1,backend.example:443 lb rr"; do
    printf 'listen 127.0.0.1:%s transparent\nrules r.conf\n' "$port" > "$tmp/etc/titer.conf"
    printf '* -> %s\n' "$act" > "$tmp/etc/r.conf"
    expect 0 "valid" -- "$T" -t -c "$tmp/etc/titer.conf"
done
# the check walks every rule: an unsupported action in rule 16 (a full first allocation) is found
printf 'listen 127.0.0.1:%s transparent\nrules r.conf\n' "$port" > "$tmp/etc/titer.conf"
: > "$tmp/etc/r.conf"; for i in $(seq 15); do echo "host h$i.example -> allow" >> "$tmp/etc/r.conf"; done
echo "host h16.example -> bind classifier" >> "$tmp/etc/r.conf"
expect 1 "r.conf:16: 'bind classifier' needs a classifier" -- timeout 5 "$T" -c "$tmp/etc/titer.conf"
# files titer cannot write: clear errors at start
# (a directory no user can make one in, root included: /proc on Linux, devfs's /dev on FreeBSD)
if [ "$OS" = FreeBSD ]; then
    printf 'listen 127.0.0.1:%s transparent\naccess_log /dev/titer-none/dir/a.log\n' "$port" > "$tmp/al.conf"
    expect 1 "titer: access_log /dev/titer-none/dir/a.log: cannot create directory /dev/titer-none: Operation not supported" -- timeout 5 "$T" -c "$tmp/al.conf"
elif [ "$OS" = OpenBSD ]; then
    # OpenBSD has no /proc, and its /dev is an ordinary file system where root can make a directory (it would stay
    # behind): the refusal is checked for a user who has no access to /dev, which titer explains by the mode of /dev
    if [ "$(id -u)" != 0 ]; then
        printf 'listen 127.0.0.1:%s transparent\naccess_log /dev/titer-none/dir/a.log\n' "$port" > "$tmp/al.conf"
        expect 1 "titer: access_log /dev/titer-none/dir/a.log: cannot create directory /dev/titer-none: no access for uid $(id -u) by the mode of /dev (owner uid 0, mode " -- timeout 5 "$T" -c "$tmp/al.conf"
    else
        skip "access_log in a directory that cannot be made: /proc does not exist and root can make a directory in /dev (ffs, not devfs); run as a user"
    fi
else
    printf 'listen 127.0.0.1:%s transparent\naccess_log /proc/titer-none/dir/a.log\n' "$port" > "$tmp/al.conf"
    expect 1 "titer: access_log /proc/titer-none/dir/a.log: cannot create directory /proc/titer-none: No such file or directory" -- timeout 5 "$T" -c "$tmp/al.conf"
fi
: > "$tmp/plain"
printf 'listen 127.0.0.1:%s transparent\naccess_log %s/plain/a.log\n' "$port" "$tmp" > "$tmp/al.conf"
expect 1 "titer: access_log $tmp/plain/a.log: Not a directory" -- timeout 5 "$T" -c "$tmp/al.conf"
printf 'listen 127.0.0.1:%s transparent\npid_file /nonexistent/dir/t.pid\n' "$port" > "$tmp/pf.conf"
expect 1 "titer: pid_file /nonexistent/dir/t.pid: No such file or directory" -- timeout 5 "$T" -c "$tmp/pf.conf"

# open-file limit: raised as far as the hard limit allows (seen in /proc, procstat -l on FreeBSD), with a warning
# when too low. nofile SOFT HARD: the command that starts a program with those limits, in the array LIM
# OpenBSD: ulimit in a subshell sets the limits (the hard limit of a user can only be lowered, to at most the login
# class's openfiles-max: FDHI, 4096 elsewhere), and no interface reads the limit of a running process (no /proc, no
# procstat -l, no prlimit): softlimit takes the value from the warning titer writes when the limit it set stays
# below the need, which names the limit as getrlimit gave it back; a limit that is enough is checked by the absence
# of the warning (the raise from the soft limit started with, below the need, is proved by it), not by its value
nofile() {
    if [ "$OS" = FreeBSD ]; then LIM=(limits -n "$2" limits -S -n "$1")
    elif [ "$OS" = OpenBSD ]; then
        LIM=(sh -c 'ulimit -S -n "$1" && ulimit -H -n "$2" && shift 2 && exec "$@"' sh "$1" "$2")
    else LIM=(prlimit --nofile="$1:$2"); fi
}
softlimit() {   # softlimit PID ERRFILE
    if [ "$OS" = FreeBSD ]; then procstat -l "$1" | awk '$3 == "openfiles" {print $4}'
    elif [ "$OS" = OpenBSD ]; then sed -n 's/.*open-file limit \([0-9]*\) is low.*/\1/p' "$2" | head -n 1
    else awk '/Max open files/ {print $4}' "/proc/$1/limits"; fi
}
# soft_is VALUE READ ERRFILE: the soft limit read is VALUE. OpenBSD reads none: the titer started and wrote no warning,
# which proves the limit is at least the need (and VALUE itself where the hard limit given is the need)
soft_is() {
    if [ "$OS" = OpenBSD ]; then grep -qs started "$3" && ! grep -q "open-file limit" "$3"; else [ "$2" = "$1" ]; fi
}
FDHI=4096
if [ "$OS" = OpenBSD ]; then
    h=$(ulimit -H -n)
    [ "$h" != unlimited ] && [ "$h" -lt 4096 ] && FDHI=$h
    skip "the exact soft limit of a running titer (need + 960 when the hard limit allows) is not read: OpenBSD has no /proc/PID/limits, procstat -l or prlimit; checks that read it use the warning or the absence of the warning, and a hard limit of $FDHI (login.conf openfiles-max; an unprivileged user cannot raise it) stands in for 4096"
fi
printf 'listen 127.0.0.1:%s transparent\nmax_connections 1000\n' "$port" > "$tmp/fd.conf"
nofile 256 $FDHI; "${LIM[@]}" "$T" -c "$tmp/fd.conf" 2> "$tmp/fd.err" &
tp=$!
for _ in $(seq 50); do grep -qs started "$tmp/fd.err" && break; sleep 0.1; done
soft=$(softlimit "$tp" "$tmp/fd.err")
stop_titer "$tp"
if [ "$soft" = $FDHI ] && grep -q "open-file limit $FDHI is low for max_connections 1000" "$tmp/fd.err"; then pass=$((pass + 1)); else
    fail=$((fail + 1)); echo "FAIL: fd limit: soft=$soft"; cat "$tmp/fd.err"; fi
printf 'listen 127.0.0.1:%s transparent\nmax_connections 100\nworkers 2\n' "$port" > "$tmp/fd2.conf"
nofile 256 $FDHI; "${LIM[@]}" "$T" -c "$tmp/fd2.conf" 2> "$tmp/fd2.err" &
tp=$!
for _ in $(seq 50); do grep -qs started "$tmp/fd2.err" && break; sleep 0.1; done
soft=$(softlimit "$tp" "$tmp/fd2.err")
stop_titer "$tp"
# (OpenBSD: no warning although the limit started at 256 and the need is 792 = 100*6+2*64+64: raised to at least that)
if soft_is 1752 "$soft" "$tmp/fd2.err" && ! grep -q "open-file limit" "$tmp/fd2.err"; then pass=$((pass + 1)); else
    fail=$((fail + 1)); echo "FAIL: fd limit for 100 connections: soft=$soft (want 100*6+2*64+1024=1752)"; cat "$tmp/fd2.err"; fi

# exactly enough descriptors (max_connections*6 + 64 per worker for its kept pipes + 64): no warning
printf 'listen 127.0.0.1:%s transparent\nmax_connections 100\nworkers 2\n' "$port" > "$tmp/fd3.conf"
nofile 256 792; "${LIM[@]}" "$T" -c "$tmp/fd3.conf" 2> "$tmp/fd3.err" &
tp=$!
for _ in $(seq 50); do grep -qs started "$tmp/fd3.err" && break; sleep 0.1; done
soft=$(softlimit "$tp" "$tmp/fd3.err")
stop_titer "$tp"
if soft_is 792 "$soft" "$tmp/fd3.err" && ! grep -q "open-file limit" "$tmp/fd3.err"; then pass=$((pass + 1)); else
    fail=$((fail + 1)); echo "FAIL: fd limit exactly enough: soft=$soft"; cat "$tmp/fd3.err"; fi
printf 'listen 127.0.0.1:%s transparent\nmax_connections 100\nworkers 2\n' "$port" > "$tmp/fd4.conf"
nofile 256 791; "${LIM[@]}" "$T" -c "$tmp/fd4.conf" 2> "$tmp/fd4.err" &
tp=$!
for _ in $(seq 50); do grep -qs started "$tmp/fd4.err" && break; sleep 0.1; done
stop_titer "$tp"
if grep -q "open-file limit 791 is low for max_connections 100" "$tmp/fd4.err"; then pass=$((pass + 1)); else
    fail=$((fail + 1)); echo "FAIL: fd limit one short: no warning"; cat "$tmp/fd4.err"; fi
# a dns listener adds a descriptor per forwarded query and TCP client (1024 + 256); one short: the warning names it
# (dns_upstream is given: a build system without a DNS server in /etc/resolv.conf refuses a dns listener without one)
# (OpenBSD: 20 connections, which need 1592, below the hard limit of an unprivileged user, in place of 100 and 2072)
DMC=100 DNEED=2072
[ "$OS" = OpenBSD ] && DMC=20 DNEED=1592
printf 'listen 127.0.0.1:%s dns\ndns_upstream 192.0.2.53:53\nmax_connections %s\nworkers 2\n' "$port" "$DMC" > "$tmp/fd5.conf"
nofile 256 $FDHI; "${LIM[@]}" "$T" -c "$tmp/fd5.conf" 2> "$tmp/fd5.err" &
tp=$!
for _ in $(seq 50); do grep -qs started "$tmp/fd5.err" && break; sleep 0.1; done
soft=$(softlimit "$tp" "$tmp/fd5.err")
stop_titer "$tp"
if [ "$OS" = OpenBSD ] && [ "$FDHI" -lt "$DNEED" ]; then
    # the hard limit of the user (login.conf openfiles-max, 1024 by default) is below what a dns listener needs, and an
    # unprivileged user cannot raise it: titer raises the soft limit to the hard one and warns with its need
    if grep -q "open-file limit $FDHI is low for max_connections $DMC with dns listeners (needs about $DNEED)" "$tmp/fd5.err"; then
        pass=$((pass + 1)); else
        fail=$((fail + 1)); echo "FAIL: fd limit with a dns listener under a hard limit of $FDHI: no warning naming the need $DNEED"
        cat "$tmp/fd5.err"; fi
    skip "the dns listener's descriptor need ($DNEED) is above the hard limit of $FDHI: the limit that is just enough and the one short of it cannot be set by an unprivileged user (they run where the hard limit is $DNEED or more); the warning with the need is checked instead"
else
    nofile 256 $((DNEED - 1)); "${LIM[@]}" "$T" -c "$tmp/fd5.conf" 2> "$tmp/fd6.err" &
    tp=$!
    for _ in $(seq 50); do grep -qs started "$tmp/fd6.err" && break; sleep 0.1; done
    stop_titer "$tp"
    if soft_is 3032 "$soft" "$tmp/fd5.err" && ! grep -q "open-file limit" "$tmp/fd5.err" &&
       grep -q "open-file limit $((DNEED - 1)) is low for max_connections $DMC with dns listeners (needs about $DNEED)" "$tmp/fd6.err"; then
        pass=$((pass + 1)); else
        fail=$((fail + 1)); echo "FAIL: fd limit with a dns listener: soft=$soft (want 100*6+2*64+1024+256+1024=3032)"
        cat "$tmp/fd5.err" "$tmp/fd6.err"; fi
fi

# out of descriptors with clients waiting: the listeners of the workers, the dns listener's TCP socket, the admin
# address and the control socket are each left alone for a moment instead of waking their thread again at once
# (a busy loop that wrote millions of "accept: Too many open files" lines a second), and serve again afterwards
hold reserve; p2=$held
hold reserve; p3=$held
printf 'listen 127.0.0.1:%s transparent\nlisten 127.0.0.1:%s dns\ndns_upstream 127.0.0.1:9\nadmin 127.0.0.1:%s\nadmin_socket %s/ctl.sock\nworkers 2\nhello_timeout 30s\nmax_connections 1000\nseccomp no\nlandlock no\n' \
    "$port" "$p2" "$p3" "$tmp" > "$tmp/fdx.conf"
nofile 64 64; "${LIM[@]}" "$T" -c "$tmp/fdx.conf" 2> "$tmp/fdx.err" &
tp=$!
for _ in $(seq 50); do grep -qs started "$tmp/fdx.err" && break; sleep 0.1; done
out=$(python3 - "$tp" "$port" "$p2" "$p3" "$tmp/ctl.sock" <<'PY'
import socket, subprocess, sys, time
pid, ports, path = sys.argv[1], [int(p) for p in sys.argv[2:5]], sys.argv[5]
def ticks():
    # user and system time in 1/100 s: /proc on Linux, ps(1) cputime (M:SS.hh) on FreeBSD and OpenBSD
    if sys.platform.startswith(("freebsd", "openbsd")):
        m, sec = subprocess.run(["ps", "-o", "cputime=", "-p", pid], capture_output=True, text=True,
                                check=True).stdout.strip().split(":")
        return int(m) * 6000 + round(float(sec) * 100)
    f = open(f"/proc/{pid}/stat").read().rsplit(")", 1)[1].split()
    return int(f[11]) + int(f[12])
start, held = time.monotonic(), []
for p in ports:
    for _ in range(80):
        try: held.append(socket.create_connection(("127.0.0.1", p), timeout=0.2))
        except OSError: pass
for _ in range(40):
    u = socket.socket(socket.AF_UNIX)
    u.settimeout(0.2)
    try: u.connect(path); held.append(u)
    except OSError: u.close()
time.sleep(0.5)
t0 = ticks(); time.sleep(2); used = ticks() - t0
for s in held: s.close()
time.sleep(0.5)
s = socket.create_connection(("127.0.0.1", ports[2]), timeout=3)
s.sendall(b"GET /metrics HTTP/1.1\r\nHost: x\r\n\r\n")
answer = s.recv(64).decode(errors="replace").split("\r\n")[0]
print(used, int(time.monotonic() - start) + 1, answer)
PY
)
stop_titer "$tp"
read -r ticks secs answer <<< "$out"
warns=$(grep -c "accept: $EMFILE" "$tmp/fdx.err")
# at most one line a second from each of the 2 workers, the dns thread, the admin thread, and one more each
if [ -n "$ticks" ] && [ "$ticks" -lt 50 ] && [ "$warns" -ge 1 ] && [ "$warns" -le $((4 * secs + 4)) ] &&
   [[ "$answer" == "HTTP/1."?" 200"* ]]; then
    pass=$((pass + 1)); else
    fail=$((fail + 1)); echo "FAIL: out of descriptors: $ticks CPU ticks in 2 s (want < 50), $warns warnings in $secs s (want 1-$((4 * secs + 4))), answer '$answer'"
    sort "$tmp/fdx.err" | uniq -c | sort -rn | head -8; fi

# a valid configuration starts, writes its pid file, stops on SIGTERM with status 0 and removes the pid file
printf 'listen 127.0.0.1:%s transparent\npid_file %s/titer.pid\n' "$port" "$tmp" > "$tmp/run.conf"
ADMIN=$("$T" -V | grep -cw admin || true)
[ "$ADMIN" = 1 ] && printf 'admin_socket %s/run.sock\n' "$tmp" >> "$tmp/run.conf"
"$T" -c "$tmp/run.conf" 2> "$tmp/run.err" &
tp=$!
for _ in $(seq 50); do [ -s "$tmp/titer.pid" ] && break; sleep 0.1; done
if [ "$(cat "$tmp/titer.pid" 2>/dev/null)" = "$tp" ]; then pass=$((pass + 1)); else fail=$((fail + 1)); echo "FAIL: pid file missing or wrong"; fi
# titerctl help: the list of commands, exit 0; titer ctl is titerctl; a command titer refuses: exit 1 and the reason
# (exit 2 and 3: above; proves: F-CTL)
if [ "$ADMIN" = 1 ]; then
    for _ in $(seq 50); do [ -S "$tmp/run.sock" ] && break; sleep 0.1; done
    expect 0 "help                              this list" -- "$tmp/titerctl" -s "$tmp/run.sock" help
    expect 0 "rules show                        every rule in use, as written, with its origin" -- "$tmp/titerctl" -s "$tmp/run.sock" help
    h1=$("$tmp/titerctl" -s "$tmp/run.sock" help 2>&1); h2=$("$T" ctl -s "$tmp/run.sock" help 2>&1); rc=$?
    if [ "$rc" -eq 0 ] && [ -n "$h1" ] && [ "$h1" = "$h2" ]; then pass=$((pass + 1)); else
        fail=$((fail + 1)); printf 'FAIL: titer ctl help (exit %s) differs from titerctl help:\n%s\n---\n%s\n' "$rc" "$h2" "$h1"; fi
    expect 1 "titerctl: no connection 999999" -- "$T" ctl -s "$tmp/run.sock" kill 999999
else
    skip "titerctl help and exit 1: built without admin"
fi
# a port held by another program (not titer) cannot be used
hold listen
printf 'listen 127.0.0.1:%s transparent\n' "$held" > "$tmp/busy.conf"
expect 1 "listen 127.0.0.1:$held: bind: $INUSE" -- timeout 5 "$T" -c "$tmp/busy.conf"
kill "$holder" 2>/dev/null; wait "$holder" 2>/dev/null
stop_titer "$tp"; rc=$?
if [ "$rc" -eq 0 ] && [ ! -e "$tmp/titer.pid" ] && grep -q "titer\[info\]: started" "$tmp/run.err" && grep -q "stopped" "$tmp/run.err"; then pass=$((pass + 1)); else
    fail=$((fail + 1)); echo "FAIL: SIGTERM: exit $rc, pid file $( [ -e "$tmp/titer.pid" ] && echo kept || echo removed)"; cat "$tmp/run.err"; fi

echo "tests/cli/test_cli.sh: $pass/$((pass + fail)) checks passed"
[ "$fail" -eq 0 ]
