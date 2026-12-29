#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
# The system changes of titer system apply and their journal (titer(8) "SYSTEM CHANGES"), run as root of an
# unprivileged user, network and mount namespace (unshare -rmn): the namespace's nftables, policy rules, routes and
# forwarding sysctls are this test's own. Checked: apply makes exactly the changes the configuration asks for (the
# table inet titer, fwmark rules and local routes for TPROXY, forwarding) and records each with its earlier value;
# applying again keeps the earlier values; undo leaves the namespace byte for byte as before (nft list ruleset, ip
# rule, ip route show table all, the sysctls), a foreign table untouched throughout; a crash's leftovers are taken
# back by the next apply; entries of another boot are dropped without an undo; the journal of revision 56 moved to the
# directory of root's (one others may write left and named), a journal directory others may write refused; a journal
# that is not root's, a link,
# or one naming a change or an owner outside the vocabulary is refused and nothing runs; an unknown subcommand is
# a usage error; titer -t refuses inconsistent firewall directives; titerctl changes
# and titerctl undo. Exit 77 without unshare, nft or ip, or a titer without the feature firewall.
#   tests/cli/test_syschange.sh [TITER]
# proves: F-SYSCHANGE F-HANDOVER
set -u
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
BIN=$(realpath "${1:-$ROOT/titer}")
for t in unshare nft ip; do command -v $t > /dev/null 2>&1 || { echo "SKIP: $t is needed"; exit 77; }; done
"$BIN" -V | grep -q '^features:.* firewall' || { echo "SKIP: titer without the feature firewall"; exit 77; }
unshare -rmn true 2> /dev/null || { echo "SKIP: no user namespaces"; exit 77; }
umask 022
T=$(mktemp -d "${TITER_TEST_TMP:-/tmp}/titer-sys.XXXXXX")
trap 'rm -rf "$T"' EXIT
chmod 755 "$T"
cp "$BIN" "$T/titer"
ln -s titer "$T/titerctl"
# the shim of the short sysctl write, for a dynamically linked titer
if command -v "${CC:-cc}" > /dev/null 2>&1 && ! file -L "$BIN" 2> /dev/null | grep -q 'statically linked'; then
    "${CC:-cc}" -shared -fPIC -o "$T/short.so" "$ROOT/tests/cli/sysctl_short.c" -ldl 2> /dev/null || rm -f "$T/short.so"
fi
# a titer built with AddressSanitizer (make asan) refuses to start when a preloaded library comes before the ASan
# runtime; the shim intercepts write() only, so the runtime's check of the order is turned off for those runs
PRELOAD_ENV=
if grep -qa __asan_init "$BIN"; then
    PRELOAD_ENV="ASAN_OPTIONS=${ASAN_OPTIONS:+$ASAN_OPTIONS:}verify_asan_link_order=0"
    echo "note: titer built with AddressSanitizer: the runs with the preloaded shim set verify_asan_link_order=0"
fi
export PRELOAD_ENV

cat > "$T/in.sh" << 'EOF'
set -u
T=$1
pass=0 fail=0
ok()  { pass=$((pass + 1)); }
bad() { fail=$((fail + 1)); printf 'FAIL: %s\n' "$*"; }
check() { name=$1; shift; if "$@" > "$T/out" 2>&1; then ok; else bad "$name"; sed 's/^/    /' "$T/out" | head -20; fi; }
dg() { sha256sum "$1" | cut -c1-64; }
export TITER_JOURNAL=$T/state/changes.json PATH="$T:$PATH"
J=$TITER_JOURNAL
mkdir -m 755 "$T/state"
ip link set lo up
echo 0 > /proc/sys/net/ipv4/ip_forward
echo 0 > /proc/sys/net/ipv6/conf/all/forwarding
# a firewall of the machine's own: a table titer never touches
nft -f - << 'NFT'
table inet mine {
  chain input { type filter hook input priority 0; policy accept; tcp dport 22 counter accept; }
  chain forward { type filter hook forward priority 0; policy accept; ct state invalid drop; }
}
NFT
snap() {
  nft list ruleset; ip -4 rule; ip -6 rule; ip -4 route show table all; ip -6 route show table all
  cat /proc/sys/net/ipv4/ip_forward /proc/sys/net/ipv6/conf/all/forwarding
}
snap > "$T/before"
nft list table inet mine > "$T/mine.before"
same() { snap > "$T/now"; cmp -s "$T/before" "$T/now" || { diff "$T/before" "$T/now"; return 1; }; }
mine() { nft list table inet mine | cmp -s - "$T/mine.before"; }

cat > "$T/tproxy.conf" << 'C'
listen 0.0.0.0:296 tproxy keep_client_ip name=lan
listen [::]:296 tproxy keep_client_ip name=lan6
listen 0.0.0.0:299 quic keep_client_ip name=quic
listen [::]:299 quic keep_client_ip name=quic6
listen 127.0.0.1:298 transparent name=local
firewall yes
firewall_interfaces eth1 wlan*
forwarding yes
user root
default allow
C
check "titer -t accepts the firewall directives" titer -t -c "$T/tproxy.conf"
check "titer system show needs no root and changes nothing" sh -c "titer system show -c $T/tproxy.conf > $T/show && test ! -e $J"
check "show: the TPROXY rule of each interface and family" sh -c "grep -c 'tproxy ip6\{0,1\} to :296 meta mark set 0x7469 accept' $T/show | grep -qx 4"
check "show: QUIC on UDP 443" grep -q 'iifname "wlan\*" fib daddr type != local meta nfproto ipv6 udp dport { 443 } tproxy ip6 to :299' "$T/show"
check "show: this machine's own connections, titer's user (uid 0 here) left out" \
    grep -q 'meta skuid != 0 oifname != "lo" meta nfproto ipv4 tcp dport { 80, 443 } dnat ip to 127.0.0.1:298' "$T/show"
check "show: policy routing of both families" sh -c "grep -c 'rule add fwmark 0x7469 lookup 29801' $T/show | grep -qx 2"
# the forward guard: forwarded connections of eth1 and wlan* to the redirected ports that were not
# redirected get a reset (TCP) or a port unreachable (UDP to the quic ports), in both directions, both families
check "show: the forward chain of the guard" grep -q 'chain forward {' "$T/show"
check "show: DNATed connections leave the chain first, by a test of the bit (fwguard-1)" sh -c "sed -n '/chain forward {/{n;n;p}' $T/show | grep -qx '[[:space:]]*ct status dnat accept'"
check "show: a TCP reset per interface and direction, one rule for both families, no conntrack direction" sh -c "grep -c '[io]ifname \"[^\"]*\" tcp \(dport\|sport\) { 80, 443 } counter reject with tcp reset\$' $T/show | grep -qx 4"
check "show: the client's packets matched on its interface, the server's on the way out to it" sh -c \
    "grep -q 'iifname \"wlan\\*\" tcp dport { 80, 443 } counter' $T/show && grep -q 'oifname \"eth1\" tcp sport { 80, 443 } counter' $T/show"
check "show: UDP to the quic ports rejected per interface and direction" sh -c "grep -c '[io]ifname \"[^\"]*\" udp \(dport\|sport\) { 443 } counter reject\$' $T/show | grep -qx 4"
check "show: one family alone: its rules name it" sh -c "sed 's/^listen \\[::\\]:.*//' $T/tproxy.conf > $T/v4.conf && titer system show -c $T/v4.conf | grep -c 'meta nfproto ipv4 [tu][cd]p [ds]port { [0-9, ]* } counter reject' | grep -qx 8"

check "apply" titer system apply -c "$T/tproxy.conf"
check "the table inet titer is loaded" nft list table inet titer
check "its TPROXY rules" sh -c "nft list chain inet titer tproxy_prerouting | grep -c 'tproxy ip' | grep -qx 8"
check "the forward chain is loaded, a filter chain at the forward stage (the DNAT exemption, 8 rejects)" sh -c "nft list chain inet titer forward > $T/fw && grep -q 'type filter hook forward priority filter; policy accept;' $T/fw && grep -qx '[[:space:]]*ct status dnat accept' $T/fw && grep -c 'counter packets [0-9]* bytes [0-9]* reject' $T/fw | grep -qx 8"
check "IPv4 and IPv6 fwmark rules" sh -c "ip -4 rule | grep -q 'fwmark 0x7469 lookup 29801' && ip -6 rule | grep -q 'fwmark 0x7469 lookup 29801'"
check "local default routes of table 29801" sh -c "ip -4 route show table 29801 | grep -q '^local default dev lo' && ip -6 route show table 29801 | grep -q '^local default dev lo'"
check "forwarding on" sh -c "test \$(cat /proc/sys/net/ipv4/ip_forward) = 1 && test \$(cat /proc/sys/net/ipv6/conf/all/forwarding) = 1"
check "the foreign table untouched" mine
check "the journal: root's, mode 0644" sh -c "test \"\$(stat -c '%u %a' $J)\" = '0 644'"
check "the journal: 7 changes, the earlier values of the sysctls" sh -c \
    "titer system status | grep -c '(titer ' | grep -qx 7 && grep -q '\"key\": \"net.ipv4.ip_forward\", \"before\": \"0\", \"value\": \"1\"' $J"
check "applied again: the same journal (earlier values kept)" sh -c "cp $J $T/j1 && titer system apply -c $T/tproxy.conf && sed 's/\"time\": [0-9]*//' $J > $T/a && sed 's/\"time\": [0-9]*//' $T/j1 > $T/b && cmp -s $T/a $T/b"
check "titerctl changes lists them" sh -c "titerctl changes | grep -q 'nftables table inet titer (titer $T/tproxy.conf, this boot)'"
check "titerctl changes --json" sh -c "titerctl changes --json | grep -q '\"kind\": \"ip-rule\", \"owner\": \"titer\"'"
check "undo --stop -c of another configuration leaves them" sh -c "titer system undo --stop -c $T/other.conf && nft list table inet titer"
check "undo --stop (the service's stop)" titer system undo --stop -c "$T/tproxy.conf"
check "... takes the table, rules and routes back" sh -c "! nft list table inet titer 2> /dev/null && ! ip -4 rule | grep -q fwmark && ! ip -6 route show table 29801 | grep -q ."
check "... keeps forwarding (the clients keep their route) and its record" sh -c "test \$(cat /proc/sys/net/ipv4/ip_forward) = 1 && titer system status | grep -c sysctl | grep -qx 2"
check "the next start: the earlier values still those from before titer" sh -c "titer system apply -c $T/tproxy.conf && grep -q '\"key\": \"net.ipv4.ip_forward\", \"before\": \"0\"' $J"
check "undo (titerctl undo, the removal)" titer system undo
check "... leaves the namespace as before" same
check "... and no journal" test ! -e "$J"
check "undo again: nothing to do" titer system undo

# a crash: titer's changes stay with their journal; the next apply of a configuration without them takes them back
check "apply (then a crash: no stop)" titer system apply -c "$T/tproxy.conf"
sed -e 's/^firewall yes$/firewall no/' -e 's/^forwarding yes$/forwarding no/' "$T/tproxy.conf" > "$T/tproxy.conf.new"
mv "$T/tproxy.conf.new" "$T/tproxy.conf"
check "the next start (firewall no) takes the leftovers back" titer system apply -c "$T/tproxy.conf"
check "... as before" same

# forwarding that was on already: nothing recorded, nothing taken back
echo 1 > /proc/sys/net/ipv4/ip_forward
printf 'listen 127.0.0.1:3910 proxy\nforwarding ipv4\n' > "$T/fwd.conf"
check "forwarding ipv4 that was on already: no change recorded" sh -c "titer system apply -c $T/fwd.conf && test ! -e $J"
echo 0 > /proc/sys/net/ipv4/ip_forward
check "forwarding ipv4: recorded" sh -c "titer system apply -c $T/fwd.conf && grep -q '\"before\": \"0\"' $J"
echo 0 > /proc/sys/net/ipv4/ip_forward
check "set back by someone else: left as it is, the entry dropped" sh -c "titer system undo && test ! -e $J && test \$(cat /proc/sys/net/ipv4/ip_forward) = 0"

# a sysctl handler that takes the number and leaves the newline after it unread (the IPv6 forwarding of Linux 6.12,
# tests/cli/sysctl_short.c): apply sets the key all the same, undo puts it back
if [ -e "$T/short.so" ]; then
    echo 0 > /proc/sys/net/ipv6/conf/all/forwarding
    printf 'listen 127.0.0.1:3910 proxy\nforwarding ipv6\n' > "$T/fwd6.conf"
    check "forwarding ipv6 through a handler that leaves the newline unread: applied" sh -c \
        "env $PRELOAD_ENV LD_PRELOAD=$T/short.so titer system apply -c $T/fwd6.conf && test \$(cat /proc/sys/net/ipv6/conf/all/forwarding) = 1"
    check "... and taken back" sh -c "env $PRELOAD_ENV LD_PRELOAD=$T/short.so titer system undo && test \$(cat /proc/sys/net/ipv6/conf/all/forwarding) = 0 && test ! -e $J"
else
    echo "skip: the short-write check (no shared shim: no compiler, or a static titer)"
fi

# transparent (NAT): a LAN listener on both families, specific addresses, every interface
cat > "$T/nat.conf" << 'C'
listen *:299 transparent name=lan
listen [::1]:298 transparent name=local6
firewall yes
firewall_interfaces any
firewall_ports 80 443 8080
user root
C
check "transparent: apply" titer system apply -c "$T/nat.conf"
check "transparent: redirect of both families on every interface" sh -c "nft list chain inet titer nat_prerouting | grep -c 'fib daddr type != local meta nfproto ipv[46] tcp dport { 80, 443, 8080 } redirect to :299' | grep -qx 2"
check "transparent: the machine's own IPv6 to [::1]:298" sh -c "nft list chain inet titer nat_output | grep -q 'meta nfproto ipv6 tcp dport { 80, 443, 8080 } dnat ip6 to \\[::1\\]:298'"
check "transparent: no policy routing" sh -c "! ip -4 rule | grep -q fwmark"
check "transparent, every interface: the guard of both families without an interface, no UDP without a quic listener" sh -c \
    "nft list chain inet titer forward > $T/fw && grep -c '^[[:space:]]*tcp \(dport\|sport\) { 80, 443, 8080 } counter packets [0-9]* bytes [0-9]* reject with tcp reset\$' $T/fw | grep -qx 2 && ! grep -q udp $T/fw"
printf 'listen 127.0.0.1:298 transparent name=local\nfirewall yes\nuser root\n' > "$T/local.conf"
check "only this machine's own connections taken: no forward chain (nothing forwarded is touched)" sh -c "titer system show -c $T/local.conf > $T/show2 && grep -q 'chain nat_output' $T/show2 && ! grep -q 'chain forward' $T/show2"
# a table inet titer of another origin: titer owns the name and replaces it
check "undo" titer system undo
# The firewall an earlier release loaded for a titer.conf with a transparent listener on a port of 1024 or above (a
# warning in 1.0.0-63; made here as that release left it: the journal's table of the same titer.conf, its redirect to
# :8443) is taken back by the start's apply (--start) that refuses the configuration, and by the package scripts'
# titer system undo --low-port, so that no redirect to a port any local user may bind outlives it; a reload's apply
# (no --start) leaves it to the titer that serves it
hp_setup() {    # the earlier release's state: true when made; with KEEP=1 the journal's other changes stay
    [ "${KEEP:-}" = 1 ] || titer system undo > /dev/null 2>&1
    sed 's/^listen \*:299 transparent/listen *:299 transparent/' "$T/nat.conf" > "$T/hp.conf"
    titer system apply -c "$T/hp.conf" > "$T/out" 2>&1 && nft list table inet titer > "$T/hp.nft" &&
        sed 's/redirect to :299/redirect to :8443/g' "$T/hp.nft" > "$T/hp8443.nft" &&
        nft delete table inet titer && nft -f "$T/hp8443.nft" &&
        sed -i 's/^listen \*:299 transparent/listen *:8443 transparent/' "$T/hp.conf" &&
        nft list table inet titer | grep -q 'redirect to :8443'
}
if hp_setup; then
    check "a reload's apply refusing a listener on port 8443: fails, the loaded firewall kept for the running titer" sh -c \
        "! titer system apply -c $T/hp.conf > $T/hp.out 2>&1 && grep -q 'a port below 1024 is needed' $T/hp.out && nft list table inet titer | grep -q 'redirect to :8443' || { cat $T/hp.out; exit 1; }"
    check "the start's apply (--start) refusing it: fails, names it, takes the earlier firewall back" sh -c \
        "! titer system apply --start -c $T/hp.conf > $T/hp.out 2>&1 && grep -q 'listener lan (transparent .*8443).*a port below 1024 is needed' $T/hp.out && grep -q 'the firewall of .*hp.conf sent connections to a port of 1024 or above.*: taken back' $T/hp.out || { cat $T/hp.out; exit 1; }"
    check "... no redirect to :8443 left, no table inet titer" sh -c "! nft list table inet titer > $T/hp.left 2>&1 || { cat $T/hp.left; exit 1; }"
    check "... the journal holds no runtime change of that titer.conf" sh -c "! titer system status | grep -q 'inet titer'"
else
    bad "the firewall of a titer.conf on port 299 not applied"; sed 's/^/    /' "$T/out" | head -5
fi
if hp_setup; then
    check "titer system undo --low-port of that titer.conf: status 0, the firewall taken back" sh -c \
        "titer system undo --low-port -c $T/hp.conf > $T/hp.out 2>&1 && ! nft list table inet titer > /dev/null 2>&1 && ! titer system status | grep -q 'inet titer' || { cat $T/hp.out; exit 1; }"
else
    bad "the earlier release's state not made again"
fi
# decided on what is loaded, not on the text: a titer.conf that does not parse at all, the earlier release's redirect
# to :8443 still loaded
if hp_setup; then
    echo 'colour blue' >> "$T/hp.conf"
    check "an unparsable titer.conf, a reload's apply: fails, the loaded firewall kept" sh -c \
        "! titer system apply -c $T/hp.conf > $T/hp.out 2>&1 && nft list table inet titer | grep -q 'redirect to :8443'"
    check "... the start's apply (--start): fails, the redirect to :8443 taken back" sh -c \
        "! titer system apply --start -c $T/hp.conf > $T/hp.out 2>&1 && grep -q 'colour' $T/hp.out && ! nft list table inet titer > /dev/null 2>&1 || { cat $T/hp.out; exit 1; }"
else
    bad "the earlier release's state not made again (unparsable case)"
fi
if hp_setup; then
    echo 'colour blue' >> "$T/hp.conf"
    check "... undo --low-port of the unparsable titer.conf: status 0, taken back" sh -c \
        "titer system undo --low-port -c $T/hp.conf > $T/hp.out 2>&1 && ! nft list table inet titer > /dev/null 2>&1 || { cat $T/hp.out; exit 1; }"
else
    bad "the earlier release's state not made again (unparsable undo case)"
fi
# every configuration of the journal, decided on root-owned facts: undo --low-port without -c keeps
# the firewall while a live titer (a process of this titer's binary) holds a socket on its port of 1024 or above (an
# instance with a configuration of its own, -c anywhere), and takes it back once that titer is stopped; a socket on
# that port of another program, or of a copy of titer under another path, keeps nothing
held() { grep -qi ":$(printf %04X "$1") [0-9A-F:]* 0A " /proc/net/tcp /proc/net/tcp6; }
listen_on() {   # listen_on PID-FILE CMD...: CMD in the background, waits (at most 10 s) for a listener on port 8443
    pf=$1; shift
    "$@" > "$T/lo.out" 2>&1 &
    echo $! > "$pf.pid"
    i=0; until held 8443; do i=$((i + 1)); [ $i -lt 100 ] || return 1; sleep 0.1; done
}
stop_on() { kill "$(cat "$1.pid")" 2> /dev/null; wait "$(cat "$1.pid")" 2> /dev/null; i=0; while held 8443 && [ $i -lt 100 ]; do i=$((i + 1)); sleep 0.1; done; }
# on any address of both families (one IPv6 socket that takes IPv4 too): it holds both redirects of the table
printf 'listen *:8443 transparent name=inst\nuser root\n' > "$T/custom-instance.conf"
if hp_setup && listen_on "$T/inst" titer -c "$T/custom-instance.conf"; then
    check "a running titer (own -c) holds port 8443: undo --low-port status 3, the redirect kept" sh -c \
        "{ titer system undo --low-port; test \$? = 3; } && nft list table inet titer | grep -q 'redirect to :8443'"
    stop_on "$T/inst"
    check "... that titer stopped: undo --low-port status 0, the redirect to :8443 taken back" sh -c \
        "titer system undo --low-port > $T/hp.out 2>&1 && ! nft list table inet titer > /dev/null 2>&1 || { cat $T/hp.out; exit 1; }"
else
    bad "the earlier release's state with a running titer on 8443 not made"; sed 's/^/    /' "$T/lo.out" | head -5
    stop_on "$T/inst"
fi
cp "$T/titer" "$T/copy-of-titer"
if hp_setup && listen_on "$T/cp" "$T/copy-of-titer" -c "$T/custom-instance.conf"; then
    check "a copy of titer under another path on port 8443: not a running titer, the redirect taken back" sh -c \
        "titer system undo --low-port > $T/hp.out 2>&1 && ! nft list table inet titer > /dev/null 2>&1 || { cat $T/hp.out; exit 1; }"
else
    bad "the earlier release's state with a copy of titer on 8443 not made"; sed 's/^/    /' "$T/lo.out" | head -5
fi
stop_on "$T/cp"
if hp_setup && listen_on "$T/py" python3 -c 'import socket,time; s=socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("0.0.0.0", 8443)); s.listen(); time.sleep(60)'; then
    check "another program on port 8443: the redirect taken back" sh -c \
        "titer system undo --low-port > $T/hp.out 2>&1 && ! nft list table inet titer > /dev/null 2>&1 || { cat $T/hp.out; exit 1; }"
else
    bad "the earlier release's state with another program on 8443 not made"; sed 's/^/    /' "$T/lo.out" | head -5
fi
stop_on "$T/py"
# a holder counts for the protocol, family and address of each redirect alone: a titer on tcp only
# leaves a udp redirect to the port bindable, one on IPv4 only the IPv6 redirect, one on 127.0.0.1 a redirect to
# 127.0.0.2; a titer of exactly the redirect's address keeps it
hp_redo() {     # hp_redo SED: the earlier release's table, edited by SED, loaded in place of the one hp_setup made
    hp_setup && sed "$1" "$T/hp8443.nft" > "$T/hpx.nft" && nft delete table inet titer && nft -f "$T/hpx.nft"
}
printf 'listen 0.0.0.0:8443 transparent name=v4\nuser root\n' > "$T/v4.conf"
printf 'listen 127.0.0.1:8443 transparent name=lo4\nuser root\n' > "$T/lo4.conf"
if hp_redo 's/^\(.*\)tcp dport \(.*\) redirect to :8443$/&\n\1udp dport 443 redirect to :8443/' &&
    nft list table inet titer | grep -q 'udp dport 443 redirect to :8443' && listen_on "$T/inst" titer -c "$T/custom-instance.conf"; then
    check "a titer on tcp/8443 alone, a udp redirect to :8443 loaded beside the tcp ones: taken back, the udp one named" sh -c \
        "titer system undo --low-port > $T/hp.out 2>&1 && ! nft list table inet titer > /dev/null 2>&1 && grep -q '(udp IPv[46]' $T/hp.out || { cat $T/hp.out; exit 1; }"
else
    bad "the earlier release's state with a udp redirect and a titer on tcp/8443 not made"; sed 's/^/    /' "$T/lo.out" | head -5
fi
stop_on "$T/inst"
if hp_setup && listen_on "$T/v4" titer -c "$T/v4.conf"; then
    check "a titer on 0.0.0.0:8443 alone, the IPv6 redirect to :8443 loaded too: taken back, IPv6 named" sh -c \
        "titer system undo --low-port > $T/hp.out 2>&1 && ! nft list table inet titer > /dev/null 2>&1 && grep -q '(tcp IPv6' $T/hp.out || { cat $T/hp.out; exit 1; }"
else
    bad "the earlier release's state with a titer on 0.0.0.0:8443 not made"; sed 's/^/    /' "$T/lo.out" | head -5
fi
stop_on "$T/v4"
if hp_redo '/nfproto ipv6/d; s/redirect to :8443/dnat ip to 127.0.0.2:8443/' && nft list table inet titer | grep -q 'dnat ip to 127.0.0.2:8443' &&
    listen_on "$T/lo4" titer -c "$T/lo4.conf"; then
    check "a titer on 127.0.0.1:8443, the redirect to 127.0.0.2:8443: another address, taken back" sh -c \
        "titer system undo --low-port > $T/hp.out 2>&1 && ! nft list table inet titer > /dev/null 2>&1 && grep -q '(tcp IPv4 127.0.0.2 port 8443)' $T/hp.out || { cat $T/hp.out; exit 1; }"
else
    bad "the earlier release's state with a redirect to 127.0.0.2:8443 not made"; sed 's/^/    /' "$T/lo.out" | head -5
fi
if hp_redo '/nfproto ipv6/d; s/redirect to :8443/dnat ip to 127.0.0.1:8443/' && nft list table inet titer | grep -q 'dnat ip to 127.0.0.1:8443' &&
    { held 8443 || listen_on "$T/lo4" titer -c "$T/lo4.conf"; }; then
    check "... the redirect to 127.0.0.1:8443, the titer's own address: status 3, kept" sh -c \
        "{ titer system undo --low-port > $T/hp.out 2>&1; test \$? = 3; } && nft list table inet titer | grep -q 'dnat ip to 127.0.0.1:8443' || { cat $T/hp.out; exit 1; }"
else
    bad "the earlier release's state with a redirect to 127.0.0.1:8443 not made"; sed 's/^/    /' "$T/lo.out" | head -5
fi
stop_on "$T/lo4"
# a local user's 300 sockets on the port (SO_REUSEPORT): every one is looked at, the redirect taken back; no limit of
# the sockets read makes it a state that cannot be told, which kept the redirect
rm -f "$T/rp.ready"
if hp_setup && listen_on "$T/rp" python3 -c 'import socket,sys,time
l=[]
for i in range(300):
    s=socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1); s.bind(("0.0.0.0", 8443)); s.listen(); l.append(s)
open(sys.argv[1], "w").close()
time.sleep(60)' "$T/rp.ready" && i=0 && until [ -e "$T/rp.ready" ] || [ $i -ge 100 ]; do i=$((i + 1)); sleep 0.1; done &&
    [ "$(grep -ci ':20FB [0-9A-F:]* 0A ' /proc/net/tcp)" -ge 300 ]; then
    check "300 sockets of another program on port 8443: undo --low-port status 0, the redirect taken back" sh -c \
        "titer system undo --low-port > $T/hp.out 2>&1 && ! nft list table inet titer > /dev/null 2>&1 || { cat $T/hp.out; exit 1; }"
else
    bad "the earlier release's state with 300 sockets on 8443 not made"; sed 's/^/    /' "$T/lo.out" | head -5
fi
stop_on "$T/rp"
# 12000 sockets of another program on [::]:8443 that take IPv4 too (SO_REUSEPORT, IPV6_V6ONLY 0) cover the IPv4
# redirect's target: whether a socket takes IPv4 is asked of sock_diag only for a running titer's own sockets, so the
# cleanup ends within 10 s with the redirect taken back; one dump per socket of the table took minutes
rm -f "$T/rp.ready"
if hp_setup && listen_on "$T/rp" python3 -c 'import resource,socket,sys,time
resource.setrlimit(resource.RLIMIT_NOFILE, (16384, max(16384, resource.getrlimit(resource.RLIMIT_NOFILE)[1])))
l=[]
for i in range(12000):
    s=socket.socket(socket.AF_INET6); s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1); s.bind(("::", 8443)); s.listen(); l.append(s)
open(sys.argv[1], "w").close()
time.sleep(300)' "$T/rp.ready" && i=0 && until [ -e "$T/rp.ready" ] || [ $i -ge 1800 ]; do i=$((i + 1)); sleep 0.1; done &&
    [ "$(grep -ci ':20FB [0-9A-F:]* 0A ' /proc/net/tcp6)" -ge 12000 ]; then
    check "12000 IPv6 sockets of another program on [::]:8443: undo --low-port ends within 10 s, the redirect taken back" sh -c \
        "timeout 10 titer system undo --low-port > $T/hp.out 2>&1 && ! nft list table inet titer > /dev/null 2>&1 || { echo \"exit \$?\"; cat $T/hp.out; exit 1; }"
else
    bad "the earlier release's state with 12000 IPv6 sockets on 8443 not made (ready file: $([ -e "$T/rp.ready" ] && echo yes || echo no), sockets: $(grep -ci ':20FB [0-9A-F:]* 0A ' /proc/net/tcp6))"; sed 's/^/    /' "$T/lo.out" | head -5
fi
stop_on "$T/rp"
# a titer of another user than root and the service user (uid 1000 of the namespace) on that port is not the
# service: the redirect taken back; without a second uid of the namespace not checked here
printf 'listen 0.0.0.0:8443 transparent name=other\n' > "$T/other-user.conf"; chmod 644 "$T/other-user.conf"
if chown 1000 "$T/lo.out" 2> /dev/null && command -v setpriv > /dev/null; then
    if hp_setup && listen_on "$T/ou" setpriv --reuid=1000 --regid=1000 --clear-groups titer -c "$T/other-user.conf"; then
        check "a titer of uid 1000 holds port 8443: not the service, undo --low-port status 0, taken back" sh -c \
            "titer system undo --low-port > $T/hp.out 2>&1 && ! nft list table inet titer > /dev/null 2>&1 || { cat $T/hp.out; exit 1; }"
    else
        bad "the earlier release's state with a titer of uid 1000 on 8443 not made"; sed 's/^/    /' "$T/lo.out" | head -5
    fi
    stop_on "$T/ou"
fi
# the table belongs to one configuration: another one's changes (its forwarding sysctl alone) stay when the table's
# configuration is taken back
printf 'listen 127.0.0.1:3910 proxy name=p\nforwarding ipv4\nuser root\n' > "$T/fwd-only.conf"
# the forwarding's titer.conf is the journal's first, so that it is judged before the table's is taken back
titer system undo > /dev/null 2>&1; echo 0 > /proc/sys/net/ipv4/ip_forward
if titer system apply -c "$T/fwd-only.conf" > "$T/fo.out" 2>&1 && KEEP=1 hp_setup; then
    check "another titer.conf's forwarding beside that table: undo --low-port takes back the table's titer.conf alone" sh -c \
        "titer system undo --low-port > $T/hp.out 2>&1 && ! nft list table inet titer > /dev/null 2>&1 && test \"\$(cat /proc/sys/net/ipv4/ip_forward)\" = 1 && titer system status | grep -q 'ip_forward' || { cat $T/hp.out; titer system status; exit 1; }"
else
    bad "the earlier release's state beside a forwarding-only titer.conf not made"; sed 's/^/    /' "$T/fo.out" | head -5
fi
titer system undo > /dev/null 2>&1
rm -f "$T/copy-of-titer"
sed -i -e 's/^listen \*:8443 transparent/listen *:299 transparent/' -e '/^colour/d' "$T/hp.conf"
check "titer system undo --low-port of a titer.conf on port 299 with its firewall loaded: status 3, nothing taken back" sh -c \
    "titer system apply -c $T/hp.conf > /dev/null && { titer system undo --low-port -c $T/hp.conf; test \$? = 3; } && nft list table inet titer | grep -q 'redirect to :299'"
titer system undo > /dev/null 2>&1
nft -f - << 'NFT'
table inet titer {
  chain prerouting { type nat hook prerouting priority dstnat; tcp dport { 80, 443 } redirect to :299; }
}
NFT
check "a table inet titer of a script is replaced" sh -c "titer system apply -c $T/nat.conf && nft list chain inet titer nat_prerouting > /dev/null && ! nft list chain inet titer prerouting 2> /dev/null"
check "... and removed with titer's" titer system undo
check "... as before" same

# firewall_forward deny, firewall_ports all, firewall_quic_ports all and firewall_bypass (F-SYSCHANGE-FORWARD)
cat > "$T/deny.conf" << 'C'
listen *:299 transparent name=lan
listen 0.0.0.0:299 quic name=quic
firewall yes
firewall_interfaces eth1 wlan*
firewall_ports all
firewall_quic_ports all
firewall_forward deny
firewall_bypass tcp/22 udp/51820 udp/60000-60010
user root
C
check "deny: titer -t accepts it" titer -t -c "$T/deny.conf"
check "deny: apply" sh -c "titer system apply -c $T/deny.conf > $T/o 2>&1 && nft list table inet titer > $T/dn"
check "deny: every TCP port of both families redirected but the bypassed ones and DNS, unicast only" sh -c \
    "grep -c 'iifname \"[^\"]*\" fib daddr type unicast meta nfproto ipv[46] tcp dport != @fw_excl_tcp redirect to :299\$' $T/dn | grep -qx 4"
check "deny: every UDP port to the quic listener but the bypassed ones and DNS" sh -c \
    "grep -c 'fib daddr type unicast meta nfproto ipv4 udp dport != @fw_excl_udp tproxy ip to :299' $T/dn | grep -qx 2"
check "deny: the left-out sets: bypass and DNS (53, 853) of each protocol" sh -c \
    "nft list set inet titer fw_excl_tcp | grep -q 'elements = { 22, 53, 853 }' && nft list set inet titer fw_excl_udp | grep -q 'elements = { 53, 853, 51820, 60000-60010 }'"
check "deny: the forward chain jumps to forward_deny for each LAN interface, after the guard" sh -c \
    "nft list chain inet titer forward > $T/fwd && test \$(grep -c 'iifname \"\\(eth1\\|wlan\\*\\)\" jump forward_deny' $T/fwd) = 2 && tail -3 $T/fwd | grep -q 'jump forward_deny'"
check "deny: between the LAN's interfaces, every protocol but TCP and UDP, the bypass list, then NFLOG and the rejects" sh -c \
    "nft list chain inet titer forward_deny | sed -n '/forward_deny {/,/^[[:space:]]*}\$/p' | sed 's/^[[:space:]]*//' | grep -v '^$' > $T/fd && diff - $T/fd" << 'X'
chain forward_deny {
oifname "eth1" return
oifname "wlan*" return
meta l4proto != { tcp, udp } return
tcp dport @fw_bypass_tcp return
udp dport @fw_bypass_udp return
limit rate 1000/second burst 1000 packets log group 29801
meta l4proto tcp counter packets 0 bytes 0 reject with tcp reset
counter packets 0 bytes 0 reject with icmpx admin-prohibited
}
X
check "deny: undo takes it all back" sh -c "titer system undo > /dev/null && ! nft list table inet titer 2> /dev/null"
check "... as before" same
printf 'listen *:299 transparent\nfirewall yes\nfirewall_interfaces eth1\nfirewall_forward deny\nuser root\n' > "$T/deny2.conf"
check "deny with explicit ports: the redirect keeps its ports, no left-out set, a forward chain with forward_deny" sh -c \
    "titer system show -c $T/deny2.conf > $T/s2 && grep -q 'tcp dport { 80, 443 } redirect to :299' $T/s2 && ! grep -q fw_excl $T/s2 && ! grep -q fw_bypass $T/s2 && grep -q 'iifname \"eth1\" jump forward_deny' $T/s2 && ! grep -q 'tcp dport @' $T/s2"
check "firewall_forward allow (the default): no forward_deny chain" sh -c \
    "sed 's/^firewall_forward deny/firewall_forward allow/' $T/deny2.conf > $T/allow.conf && titer system show -c $T/allow.conf > $T/s3 && ! grep -q forward_deny $T/s3 && grep -q 'chain forward {' $T/s3"
printf 'listen *:299 transparent\nfirewall yes\nfirewall_interfaces eth1\nfirewall_ports all\nuser root\n' > "$T/all.conf"
check "all without deny or bypass: every TCP port, no set, DNS taken too" sh -c \
    "titer system show -c $T/all.conf > $T/s4 && grep -q 'fib daddr type unicast meta nfproto ipv4 meta l4proto tcp redirect to :299' $T/s4 && ! grep -q 'fw_excl' $T/s4 && grep -q 'iifname \"eth1\" meta l4proto tcp counter reject with tcp reset' $T/s4"
for bad in "firewall_forward deny|firewall_interfaces any|needs a listener for the LAN and firewall_interfaces" \
           "firewall_bypass tcp/443|firewall_interfaces eth1|firewall_bypass tcp/443: the port is one of firewall_ports" \
           "firewall_bypass tcp/20-30 tcp/25|firewall_interfaces eth1|overlaps an earlier entry" \
           "firewall_bypass udp/0|firewall_interfaces eth1|expected udp/PORT or udp/PORT-PORT" \
           "firewall_bypass tcp/9-8|firewall_interfaces eth1|expected tcp/PORT or tcp/PORT-PORT" \
           "firewall_bypass icmp/8|firewall_interfaces eth1|expected tcp/PORT, udp/PORT" \
           "firewall_bypass gre|firewall_interfaces eth1|firewall_bypass gre: only firewall_forward deny strict refuses" \
           "firewall_bypass icmp|firewall_interfaces eth1|ICMP and ICMPv6 always pass" \
           "firewall_ports all 80|firewall_interfaces eth1|all stands alone" \
           "firewall_forward maybe|firewall_interfaces eth1|expected allow, deny or deny strict" \
           "firewall_forward allow strict|firewall_interfaces eth1|expected allow, deny or deny strict"; do
    line=${bad%%|*}; rest=${bad#*|}; ifl=${rest%%|*}; msg=${rest#*|}
    printf 'listen *:299 transparent\nfirewall yes\n%s\n%s\nuser root\n' "$ifl" "$line" > "$T/bad.conf"
    check "titer -t refuses '$line' ($msg)" sh -c "! titer -t -c $T/bad.conf 2> $T/err && grep -q '$msg' $T/err"
done
printf 'listen 127.0.0.1:298 transparent\nfirewall yes\nfirewall_forward deny\nuser root\n' > "$T/bad.conf"
check "titer -t refuses deny with this machine's own connections only (no LAN)" sh -c "! titer -t -c $T/bad.conf 2> $T/err && grep -q 'needs a listener for the LAN' $T/err"
printf 'listen *:299 transparent\nfirewall yes\nfirewall_interfaces eth1\nfirewall_bypass udp/443\nuser root\n' > "$T/ok.conf"
check "bypass udp/443 without a quic listener: accepted (no UDP is taken)" titer -t -c "$T/ok.conf"
# firewall_forward deny strict: every protocol but ICMP, ICMPv6 and the bypassed ones refused (F-SYSCHANGE-STRICT)
cat > "$T/strict.conf" << 'C'
listen *:299 transparent name=lan
firewall yes
firewall_interfaces eth1
firewall_forward deny strict
firewall_bypass tcp/22 gre proto/253 6in4
user root
C
check "strict: titer -t accepts it" titer -t -c "$T/strict.conf"
export TITER_MODULES_DIR=$T/modules
mkdir -m 755 "$T/modules"
# the umask of titer.service (UMask=0027), which the "+" lines keep
check "strict: apply" sh -c "umask 027; titer system apply -c $T/strict.conf > $T/o 2>&1 && nft list table inet titer > $T/sn"
check "strict: ICMP and ICMPv6 return, then the bypassed protocols (a set of inet_proto), TCP ports, NFLOG, the rejects" sh -c \
    "nft list chain inet titer forward_deny | sed -n '/forward_deny {/,/^[[:space:]]*}\$/p' | sed 's/^[[:space:]]*//' | grep -v '^$' > $T/sd && diff - $T/sd" << 'X'
chain forward_deny {
oifname "eth1" return
meta l4proto { icmp, ipv6-icmp } return
meta l4proto @fw_bypass_proto return
tcp dport @fw_bypass_tcp return
limit rate 1000/second burst 1000 packets log group 29801
meta l4proto tcp counter packets 0 bytes 0 reject with tcp reset
counter packets 0 bytes 0 reject with icmpx admin-prohibited
}
X
check "strict: the set of the bypassed protocols holds GRE, IPv6 in IPv4 and 253" sh -c \
    "nft list set inet titer fw_bypass_proto | tr -d ' \t\n' | grep -q 'elements={ipv6,gre,253}'"
check "deny: the journal records the kernel module nfnetlink_log, without a boot (a file: it outlives the boot)" sh -c \
    "grep -q '\"kind\": \"kernel-module\", \"owner\": \"titer\", \"name\": \"nfnetlink_log\", \"config\"' $J"
check "deny: the module is loaded at boot by systemd-modules-load (its file, titer's text)" sh -c \
    "test \"\$(cat $T/modules/titer.conf)\" = \"\$(printf '# titer: firewall_forward deny hands its drops to titer through NFLOG (titer system apply)\\nnfnetlink_log')\""
check "... root's, mode 0644 as the other files there, also under the unit's UMask=0027" sh -c \
    "test \"\$(stat -c '%u %a' $T/modules/titer.conf)\" = '0 644'"
check "deny: titer system show names the module load" sh -c \
    "titer system show -c $T/strict.conf | grep -qx 'modprobe nfnetlink_log; echo nfnetlink_log > $T/modules/titer.conf'"
check "strict: undo takes it all back" sh -c "titer system undo > /dev/null && ! nft list table inet titer 2> /dev/null"
check "... the module's file too" test ! -e "$T/modules/titer.conf"
check "a module file changed since stays at the undo (someone else's now)" sh -c \
    "titer system apply -c $T/strict.conf > /dev/null 2>&1 && echo nfnetlink_log > $T/modules/titer.conf && titer system undo > /dev/null && test -f $T/modules/titer.conf && rm $T/modules/titer.conf"
check "a module file of another program is left alone and not taken over" sh -c \
    "echo mine > $T/modules/titer.conf && titer system apply -c $T/strict.conf > /dev/null 2>&1 && titer system undo > /dev/null && test \"\$(cat $T/modules/titer.conf)\" = mine && rm $T/modules/titer.conf"
check "allow plans no module" sh -c "! titer system show -c $T/allow.conf | grep -q modprobe"
check "... as before" same
check "strict without a protocol bypassed: no fw_bypass_proto set, ICMP returns" sh -c \
    "sed '/^firewall_bypass/d' $T/strict.conf > $T/strict2.conf && titer system show -c $T/strict2.conf > $T/s5 && ! grep -q fw_bypass_proto $T/s5 && grep -q 'meta l4proto { 1, 58 } return' $T/s5 && ! grep -q 'l4proto != { tcp, udp }' $T/s5"
check "plain deny keeps passing every protocol but TCP and UDP" sh -c \
    "sed 's/^firewall_forward deny strict/firewall_forward deny/; /^firewall_bypass/d' $T/strict.conf > $T/deny3.conf && titer system show -c $T/deny3.conf > $T/s6 && grep -q 'meta l4proto != { tcp, udp } return' $T/s6 && ! grep -q 'l4proto { 1, 58 }' $T/s6"

# a policy rule or a table in use by another program: refused, not taken over, nothing half made
sed -e 's/^firewall no$/firewall yes/' "$T/tproxy.conf" > "$T/tp2.conf"
ip -4 rule add fwmark 0x7469 lookup 29801
check "an ip rule of another program: apply refused" sh -c "! titer system apply -c $T/tp2.conf 2> $T/err && grep -q 'exists already, made by another program' $T/err"
check "... that rule kept, nothing of titer's left" sh -c "ip -4 rule del fwmark 0x7469 lookup 29801 && test ! -e $J"
check "... as before" same
ip -4 route add 10.9.0.0/16 dev lo table 29801
check "routes of another program in table 29801: apply refused" sh -c "! titer system apply -c $T/tp2.conf 2> $T/err && grep -q 'has routes titer did not make' $T/err"
ip -4 route del 10.9.0.0/16 dev lo table 29801
check "... as before" same

# entries of another boot: their state is gone with that boot, they are dropped without an undo
check "apply" titer system apply -c "$T/tp2.conf"
sed 's#"boot": "[0-9a-f-]*/#"boot": "00000000-0000-0000-0000-000000000000/#' "$J" > "$J.x" && mv "$J.x" "$J" && chmod 644 "$J"
check "entries of another boot: undo drops them" sh -c "titer system undo > $T/u && ! grep -q undone $T/u && test ! -e $J && nft list table inet titer > /dev/null"
nft delete table inet titer; ip -4 rule del fwmark 0x7469 lookup 29801; ip -6 rule del fwmark 0x7469 lookup 29801
ip -4 route del local 0.0.0.0/0 dev lo table 29801; ip -6 route del local ::/0 dev lo table 29801
echo 0 > /proc/sys/net/ipv4/ip_forward; echo 0 > /proc/sys/net/ipv6/conf/all/forwarding
check "(cleaned by hand)" same

# a journal titer did not write: nothing is run
nft add table inet titer
printf '{"version": 1, "changes": [\n  {"kind": "sysctl", "owner": "titer", "key": "kernel.modprobe", "before": "0", "value": "1", "boot": "x", "config": "/x"}\n]}\n' > "$J"
check "a key outside the vocabulary: refused" sh -c "! titer system undo 2> $T/err && grep -q 'not a key titer changes' $T/err"
printf '{"version": 1, "changes": [\n  {"kind": "nft-table", "owner": "titer", "name": "mine", "boot": "x", "config": "/x"}\n]}\n' > "$J"
check "another table: refused" sh -c "! titer system undo 2> $T/err && grep -q 'titer writes only inet titer' $T/err"
check "... the table untouched" mine
printf '{"version": 1, "changes": [\n  {"kind": "nft-table", "owner": "titer", "name": "titer", "boot": "", "config": "/x"}\n]}\n' > "$J"
chmod 664 "$J"
check "a journal others may write: refused" sh -c "! titer system undo 2> $T/err && grep -q 'not writable by others' $T/err && nft list table inet titer"
rm -f "$J"; ln -s "$T/before" "$J"
check "a link: refused" sh -c "! titer system undo 2> $T/err && nft list table inet titer"
check "status of a link: refused too" sh -c "! titer system status"
rm -f "$J"; nft delete table inet titer
check "a configuration others may write: apply refused" sh -c "chmod 664 $T/tp2.conf && ! titer system apply -c $T/tp2.conf 2> $T/err && grep -q 'writable by others; it sets firewall or forwarding directives' $T/err && chmod 644 $T/tp2.conf"

# a configuration root may not trust (the service's user's; one
# others may write; one in a directory that is not root's) is acted on as root only when it sets no firewall or
# forwarding directive: then apply does nothing and leaves the journal as it is, so the service starts; with one,
# apply is refused and names the file, its owner and the fix
grep -v '^firewall\|^forwarding' "$T/tp2.conf" > "$T/plain.txt"
mkdir -m 755 "$T/cf"
cp "$T/tp2.conf" "$T/cf/own.conf"
check "apply of a configuration of root's" titer system apply -c "$T/cf/own.conf"
cp "$J" "$T/j.before"
cat "$T/plain.txt" > "$T/cf/own.conf"
chmod 664 "$T/cf/own.conf"
check "writable by others, no firewall directive: apply does nothing (exit 0)" titer system apply -c "$T/cf/own.conf"
check "... the journal as it was (the earlier changes not taken back)" sh -c "cmp $J $T/j.before && nft list table inet titer > /dev/null && ip -4 rule | grep -q 'fwmark 0x7469'"
check "... titer system show of it: no system change" sh -c "titer system show -c $T/cf/own.conf | grep -q 'asks for no system change'"
cp "$T/tp2.conf" "$T/fw.txt"
cat "$T/fw.txt" > "$T/cf/own.conf"
check "writable by others, firewall directives: refused, naming the file, its owner, mode and the fix" sh -c "! titer system apply -c $T/cf/own.conf 2> $T/err && grep -q '$T/cf/own.conf (owner root, mode 0664) is not root.s or is writable by others; it sets firewall or forwarding directives' $T/err && grep -q 'nothing applied. The fix: chown root: and chmod go-w' $T/err"
check "... the journal as it was" cmp "$J" "$T/j.before"
chmod 644 "$T/cf/own.conf"
chmod 777 "$T/cf"
# in a directory root may not trust, a file of root's (or of another user than the directory's owner) is refused
# unread, firewall directives or not: it may be a hard link someone else made there
check "a directory others may write, a file of root's with firewall directives: refused unread" sh -c "! titer system apply -c $T/cf/own.conf 2> $T/err && grep -q 'the directory $T/cf of $T/cf/own.conf (owner root, mode 0777) is not root.s or is writable by others; the file belongs to root, its directory $T/cf to root: not read' $T/err && ! grep -q 'it sets firewall' $T/err && cmp $J $T/j.before"
cat "$T/plain.txt" > "$T/cf/own.conf"
check "a directory others may write, a file of root's without them: refused unread too" sh -c "! titer system apply -c $T/cf/own.conf 2> $T/err && grep -q ': not read (in a directory root may not trust only a file of the directory.s owner is read)' $T/err && cmp $J $T/j.before"
chmod 755 "$T/cf"
# the service's user's file: a second uid of the namespace (unshare --map-auto), else not checked here
if chown 1000 "$T/cf/own.conf" 2> /dev/null; then
    check "the service user's, no firewall directive: apply does nothing (exit 0)" sh -c "titer system apply -c $T/cf/own.conf && cmp $J $T/j.before"
    cat "$T/fw.txt" > "$T/cf/own.conf"
    check "the service user's, firewall directives: refused, naming its owner" sh -c "! titer system apply -c $T/cf/own.conf 2> $T/err && grep -q '$T/cf/own.conf (owner [^r][^,]*, mode 0644) is not root.s' $T/err && cmp $J $T/j.before"
    chown 0 "$T/cf/own.conf"
    # the directory of the service's user: its own file is read for the one answer; a file of
    # root's there is refused unread; its own file with a second name is refused by the link count
    mkdir -m 755 "$T/ud"; cp "$T/plain.txt" "$T/ud/titer.conf"; chown 1000 "$T/ud" "$T/ud/titer.conf"
    check "the service user's file in its directory, no firewall directive: apply does nothing" sh -c "titer system apply -c $T/ud/titer.conf && cmp $J $T/j.before"
    chown 0 "$T/ud/titer.conf"
    check "a file of root's in the service user's directory: refused unread" sh -c "! titer system apply -c $T/ud/titer.conf 2> $T/err && grep -q 'the file belongs to root, its directory $T/ud to [^r]' $T/err && cmp $J $T/j.before"
    chown 1000 "$T/ud/titer.conf"; ln "$T/ud/titer.conf" "$T/ud/second"
    check "the service user's file with two names: refused unread by the link count" sh -c "! titer system apply -c $T/ud/titer.conf 2> $T/err && grep -q 'it has 2 links (a hard link to a file elsewhere): not read' $T/err"
    rm -rf "$T/ud"
else
    echo "note: no second uid in this namespace (no subordinate uids): the owner check of a service user's file is not run"
fi
# the file is opened as root without following a link of its own name and read from that descriptor; nothing but
# a regular file is opened. A link in a directory root may not trust is refused unread: neither the
# file it names applied nor its text in the message; a FIFO is refused at once, without waiting for a writer; a hard
# link (more than one name) in such a directory is not read either. A link in a directory of root's is followed.
mkdir -m 700 "$T/secret"
printf 'SECRET-%s-word\n' 4711 > "$T/secret/notes"
cp "$T/fw.txt" "$T/secret/fw.conf"
chmod 600 "$T/secret/notes" "$T/secret/fw.conf"
mv "$T/cf/own.conf" "$T/own.keep"
chmod 777 "$T/cf"
ln -s "$T/secret/fw.conf" "$T/cf/own.conf"
check "a link to root's firewall file in a directory others may write: refused, not followed, nothing applied" sh -c "! titer system apply -c $T/cf/own.conf 2> $T/err && grep -q '$T/cf/own.conf is a symbolic link in the directory $T/cf (owner root, mode 0777), which is not root.s or is writable by others: not followed' $T/err && cmp $J $T/j.before"
rm "$T/cf/own.conf"; ln -s "$T/secret/notes" "$T/cf/own.conf"
check "a link to a file of root's that is no configuration: refused, its text not in the message" sh -c "! titer system apply -c $T/cf/own.conf 2> $T/err && grep -q 'not followed' $T/err && ! grep -q SECRET $T/err && cmp $J $T/j.before"
rm "$T/cf/own.conf"; ln "$T/secret/fw.conf" "$T/cf/own.conf"
check "a hard link to root's firewall file in a directory others may write: refused unread" sh -c "! titer system apply -c $T/cf/own.conf 2> $T/err && grep -q 'the file belongs to root, its directory $T/cf to root: not read' $T/err && ! grep -q 'it sets firewall' $T/err && cmp $J $T/j.before"
# the hard link is refused whatever its link count when the descriptor is examined: the entry flips between a plain
# file and a hard link to root's firewall file while apply runs; no run reads it (the count read 1 once the
# extra name was renamed away between the open and fstat). Bounded: 4000 runs, the first read ends it
printf 'listen 127.0.0.1:9041 sni\n' > "$T/plain1"
rm -f "$T/stop" "$T/cf/own.conf"
( while [ ! -e "$T/stop" ]; do
    cp "$T/plain1" "$T/cf/a"; mv "$T/cf/a" "$T/cf/own.conf"
    ln "$T/secret/fw.conf" "$T/cf/c"; mv "$T/cf/c" "$T/cf/own.conf"
  done ) &
flip=$!
n=0 leak=0
while [ $n -lt 4000 ] && [ $leak = 0 ]; do
    titer system apply -c "$T/cf/own.conf" > /dev/null 2> "$T/err"
    grep -q 'it sets firewall' "$T/err" && leak=$((n + 1))
    n=$((n + 1))
done
touch "$T/stop"; wait $flip
check "a hard link renamed away during the open: never read ($n runs; read in run $leak)" sh -c "test $leak = 0 && cmp $J $T/j.before"
rm -f "$T/cf/own.conf" "$T/cf/a" "$T/cf/c" "$T/stop"
ln "$T/secret/fw.conf" "$T/cf/own.conf"
rm "$T/cf/own.conf"; mkfifo "$T/cf/own.conf"
check "a FIFO in place of the file: refused at once, unopened" sh -c "! timeout 10 titer system apply -c $T/cf/own.conf 2> $T/err; test \$? != 124 && grep -q '$T/cf/own.conf is not a regular file: not opened' $T/err && cmp $J $T/j.before"
chmod 755 "$T/cf"
check "a FIFO in a directory of root's: refused at once too" sh -c "! timeout 10 titer system apply -c $T/cf/own.conf 2> $T/err; test \$? != 124 && grep -q 'is not a regular file: not opened' $T/err"
rm "$T/cf/own.conf"; mv "$T/own.keep" "$T/cf/own.conf"
ln -s own.conf "$T/cf/link.conf"
check "a link in a directory of root's: followed, the changes recorded under the file it names" sh -c "titer system apply -c $T/cf/link.conf > $T/out2 && grep -q 'of $T/cf/own.conf\$' $T/out2 && grep -q '$T/cf/own.conf' $J && ! grep -q link.conf $J"
rm "$T/cf/link.conf"
cat "$T/fw.txt" > "$T/cf/own.conf"
check "a directory link in a directory of root's to one of root's: followed, recorded under the file it reaches" sh -c "ln -s cf $T/lk && titer system apply -c $T/lk/own.conf > $T/out2 && grep -q 'of $T/cf/own.conf\$' $T/out2 && ! grep -q '/lk/' $J && rm $T/lk"
check "root's again: undo of its changes" sh -c "titer system undo -c $T/cf/own.conf > /dev/null && test ! -e $J"
check "... as before" same
# every directory on the way counts, not only the file's own: the configuration's directory is root's,
# its parent others may write. A firewall there is not applied; the parent's owner swaps the directory for a link to
# a directory of root's (a rename and a symbolic link need write on the parent only): the link is not followed,
# neither the configuration of root's it reaches applied nor the text of a file of that name quoted
mkdir -m 755 "$T/rootetc"
printf 'listen 127.0.0.1:295 transparent\nfirewall yes\nfirewall_ports 80 443\n' > "$T/rootetc/titer.conf"
mkdir -m 777 "$T/svc"; mkdir -m 755 "$T/svc/conf"
printf 'listen 127.0.0.1:9041 sni\n' > "$T/svc/conf/titer.conf"
check "a file and directory of root's below one others may write, no firewall directive: nothing to do" sh -c "titer system apply -c $T/svc/conf/titer.conf && test ! -e $J"
cp "$T/rootetc/titer.conf" "$T/svc/conf/titer.conf"
check "... with firewall directives: refused, naming the parent" sh -c "! titer system apply -c $T/svc/conf/titer.conf 2> $T/err && grep -q 'the directory $T/svc of $T/svc/conf/titer.conf (owner root, mode 0777) is not root.s or is writable by others; it sets firewall' $T/err && test ! -e $J"
printf 'listen 127.0.0.1:9041 sni\n' > "$T/svc/conf/titer.conf"
mv "$T/svc/conf" "$T/svc/conf.real"; ln -s "$T/rootetc" "$T/svc/conf"
check "the directory swapped for a link to root's: not followed, nothing applied" sh -c "! titer system apply -c $T/svc/conf/titer.conf > $T/out2 2> $T/err && grep -q '$T/svc/conf is a symbolic link in the directory $T/svc (owner root, mode 0777), which is not root.s or is writable by others: not followed' $T/err && ! grep -q applied $T/out2 && test ! -e $J"
check "... the ruleset, rules, routes and sysctls as they were" same
printf 'SECRET-4711-word and more\n' > "$T/rootetc/titer.conf"; chmod 600 "$T/rootetc/titer.conf"
check "... to a root-only file of that name: its text not quoted" sh -c "! titer system apply -c $T/svc/conf/titer.conf 2> $T/err && grep -q 'not followed' $T/err && ! grep -q SECRET $T/err && test ! -e $J"
check "... nor through a relative path from the parent" sh -c "cd $T/svc && ! titer system apply -c conf/titer.conf 2> $T/err && grep -q 'not followed' $T/err && ! grep -q SECRET $T/err"
rm "$T/svc/conf"; mv "$T/svc/conf.real" "$T/svc/conf"; chmod 755 "$T/svc"
[ ! -e "$J" ] || titer system undo > /dev/null    # after a failure above: the next checks start clean

# root's apply builds the plan from the text alone: the files titer.conf names (pages, users, keys) are titer's
# to read as the user the unit runs it as (User=titer, mostly without a 'user' line), so apply neither opens nor
# checks them (a page file of the service's user stopped the start)
mkdir -m 755 "$T/u675"
{ printf 'listen *:299 transparent name=lan\nfirewall yes\nfirewall_interfaces any\ndeny_page deny.html\n'
} > "$T/u675/titer.conf"
check "files named by titer.conf missing: apply builds the firewall all the same" sh -c "titer system apply -c $T/u675/titer.conf > $T/out2 && grep -q 'applied .* of $T/u675/titer.conf' $T/out2 && nft list chain inet titer nat_prerouting | grep -q 'redirect to :299' && titer system undo -c $T/u675/titer.conf > /dev/null && test ! -e $J"
printf '<p>denied</p>\n' > "$T/u675/deny.html"
if chown 1000 "$T/u675/deny.html" 2> /dev/null; then
    check "files of the service's user, no 'user' line: apply builds the firewall" sh -c "titer system apply -c $T/u675/titer.conf > $T/out2 2> $T/err && grep -q 'applied .* of $T/u675/titer.conf' $T/out2 && nft list chain inet titer nat_prerouting | grep -q 'redirect to :299' && ! grep -q . $T/err"
    check "... and takes it back" sh -c "titer system undo -c $T/u675/titer.conf > /dev/null && test ! -e $J"
fi

# an unknown subcommand; a journal entry of an owner outside the vocabulary
check "an unknown subcommand is a usage error (exit 2)" sh -c "titer system frobnicate 2> $T/err; test \$? = 2 && grep -q '^usage: titer system' $T/err && test ! -e $J"
printf '{"version": 1, "changes": [\n  {"kind": "nft-table", "owner": "other", "name": "titer", "boot": "x", "config": "/x"}\n]}\n' > "$J"
check "a journal entry of another owner: refused" sh -c "! titer system undo 2> $T/err && grep -q 'unknown owner' $T/err"
rm -f "$J"

# the journal's lock is a regular file of root's with one link: another name of it, put where only
# root may write, is refused before anything is changed
rm -f "$J.lock"; : > "$T/lock2"; ln "$T/lock2" "$J.lock"
check "a lock with two names: apply refused, nothing applied" sh -c "! titer system apply -c $T/local.conf 2> $T/err && grep -q '$J.lock: not a regular file of root.s with one link' $T/err && ! nft list table inet titer 2> /dev/null && test ! -e $J"
check "... undo refused too" sh -c "! titer system undo 2> $T/err && grep -q 'not a regular file of root.s with one link' $T/err"
rm -f "$J.lock" "$T/lock2"
check "the lock made again, one link: apply goes on" sh -c "titer system apply -c $T/local.conf > /dev/null && nft list table inet titer > /dev/null && titer system undo --stop -c $T/local.conf && ! nft list table inet titer 2> /dev/null"
rm -f "$J" "$J.lock"

# the default journal (no TITER_JOURNAL): the one of revision 56 and earlier, in the service's state directory
# /var/lib/titer, is moved to the directory of root's alone by the first command of root's when it is root's and no
# one else may write it; otherwise it is left, named and not trusted. Once: the marker .journal-moved is written
# either way, and the old path is never read again. A journal directory others may write is refused.
OLD=/var/lib/titer/changes.json NEW=/var/lib/titer-system/changes.json MK=/var/lib/titer-system/.journal-moved
D0="env -u TITER_JOURNAL"
mkdir -p /var/lib/titer; chmod 755 /var /var/lib
oldj() { TITER_JOURNAL=$OLD titer system apply -c $T/local.conf > /dev/null && rm -f $OLD.lock; }   # a real journal there
oldj
chmod 664 $OLD
check "an old journal others may write: left, named, nothing taken back" sh -c "$D0 titer system undo 2> $T/err; grep -q '^titer system: $OLD not moved to $NEW: ' $T/err && test -e $OLD && test ! -e $NEW && test -e $MK && nft list table inet titer > /dev/null || { cat $T/err; exit 1; }"
chmod 644 $OLD
check "... made root's alone afterwards: still not read (the move is done once)" sh -c "$D0 titer system undo 2> $T/err && ! grep -q moved $T/err && test -e $OLD && nft list table inet titer > /dev/null || { cat $T/err; exit 1; }"
rm -f $MK
check "an old journal of root's: moved, then undone from its new place" sh -c "$D0 titer system undo 2> $T/err && grep -q '^titer system: the journal moved from $OLD to $NEW' $T/err && test ! -e $OLD && test -e $MK && ! nft list table inet titer 2> /dev/null && test \"\$(stat -c '%u %a' /var/lib/titer-system)\" = '0 711' || { cat $T/err; exit 1; }"
oldj
check "a stale old journal back after the move (no journal since the undo): not read, its table kept" sh -c "$D0 titer system undo 2> $T/err && ! grep -q moved $T/err && test -e $OLD && test ! -e $NEW && nft list table inet titer > /dev/null || { cat $T/err; exit 1; }"
# the unit's UMask=0027 reaches the move of the old journal and its marker: both stay 0644, so that the service's own
# user reads the journal
rm -f $MK
check "the old journal moved under umask 0027: the new one and the marker mode 644" sh -c "umask 027; $D0 titer system status > /dev/null 2> $T/err; test \"\$(stat -c '%a' $NEW)\" = 644 && test \"\$(stat -c '%a' $MK)\" = 644 || { cat $T/err; stat -c '%a %n' $NEW $MK; exit 1; }"
rm -f $NEW
nft delete table inet titer; rm -f $OLD
chmod 775 /var/lib/titer-system
check "a journal directory others may write: refused" sh -c "! $D0 titer system undo 2> $T/err && grep -q '/var/lib/titer-system: not a directory of root.s that only root writes' $T/err"
chmod 711 /var/lib/titer-system
if chown 1000 /var/lib/titer-system 2> /dev/null; then
    check "a journal directory of the service's user: refused" sh -c "! $D0 titer system undo 2> $T/err && grep -q 'not a directory of root.s that only root writes' $T/err"
fi
# the units' UMask=0027 reaches the making of the directory: mode 711 all the same, so that the service's user (not in
# root's group) can enter it to read the journal at the start and its accepted copy
rm -rf /var/lib/titer-system
check "umask 0027, first apply: the journal's directory made with mode 711" sh -c "umask 027; $D0 titer system apply -c $T/local.conf > /dev/null && test \"\$(stat -c '%u %a' /var/lib/titer-system)\" = '0 711' && test \"\$(stat -c '%a' /var/lib/titer-system/changes.json)\" = 644"
check "... taken back" sh -c "$D0 titer system undo --stop -c $T/local.conf && ! nft list table inet titer 2> /dev/null"
rm -rf /var/lib/titer-system
check "umask 0027, undo before any apply (the lock makes it): mode 711" sh -c "umask 027; $D0 titer system undo > /dev/null 2>&1; test \"\$(stat -c '%u %a' /var/lib/titer-system)\" = '0 711'"
check "... and it stays 711 after the apply that follows (a stop's undo before the first apply made it 710)" sh -c "umask 027; $D0 titer system apply -c $T/local.conf > /dev/null && test \"\$(stat -c '%u %a' /var/lib/titer-system)\" = '0 711' && $D0 titer system undo --stop -c $T/local.conf"
rm -rf /var/lib/titer /var/lib/titer-system

check "everything as before" same
check "the foreign table untouched at the end" mine
echo "test_syschange: $pass passed, $fail failed"
[ "$fail" = 0 ]
EOF

pass=0 fail=0
ok()  { pass=$((pass + 1)); }
bad() { fail=$((fail + 1)); printf 'FAIL: %s\n' "$*"; }
# titer -t refuses inconsistent firewall directives (no namespace needed)
tconf() { printf "$1" > "$T/t.conf"; "$BIN" -t -c "$T/t.conf" > "$T/t.out" 2>&1; }
if ! tconf 'listen 127.0.0.1:3910 proxy\nfirewall yes\n' && grep -q 'no transparent, tproxy or quic listener' "$T/t.out"; then ok; else bad "firewall yes without a listener"; fi
if ! tconf 'listen 0.0.0.0:8443 transparent\nfirewall yes\n' && grep -q 'firewall_interfaces names the interfaces' "$T/t.out"; then ok; else bad "a LAN listener without firewall_interfaces"; fi
if ! tconf 'listen 127.0.0.1:9443 tproxy\nfirewall yes\n' && grep -q 'on a loopback address: TPROXY hands it nothing' "$T/t.out"; then ok; else bad "tproxy on loopback"; fi
if ! tconf 'listen 0.0.0.0:8443 transparent\nlisten 0.0.0.0:8445 transparent\nfirewall yes\nfirewall_interfaces eth1\n' && grep -q 'two transparent listeners for IPv4' "$T/t.out"; then ok; else bad "two transparent listeners"; fi
if ! tconf 'listen 0.0.0.0:8443 transparent\nlisten 0.0.0.0:9443 tproxy\nfirewall yes\nfirewall_interfaces eth1\n' && grep -q 'a transparent and a tproxy listener for IPv4' "$T/t.out"; then ok; else bad "transparent and tproxy"; fi
if ! tconf 'listen 0.0.0.0:8443 transparent\nfirewall yes\nfirewall_interfaces eth1 any\n' && grep -q 'any stands alone' "$T/t.out"; then ok; else bad "any with names"; fi
if ! tconf 'listen 0.0.0.0:8443 transparent\nfirewall yes\nfirewall_interfaces "eth1"\n' && grep -q 'expected an interface name' "$T/t.out"; then ok; else bad "a quoted interface name"; fi
if ! tconf 'firewall_table 254\n' && grep -q 'other than 253, 254 and 255' "$T/t.out"; then ok; else bad "the main table"; fi
# the listen option handover and its flowtable: what they need, and their rules; none of them without the option
if "$BIN" -V | grep -q '^features:.* handover'; then
    HL='listen 0.0.0.0:299 transparent handover name=lan\nlisten [::]:299 transparent handover name=lan6\n' HF='firewall yes\nfirewall_interfaces eth1\n'
    if ! tconf 'listen 0.0.0.0:299 transparent handover\n' && grep -q 'handover needs firewall yes' "$T/t.out"; then ok; else bad "handover without firewall yes"; fi
    if ! tconf "listen 0.0.0.0:299 proxy handover\n$HF" && grep -q 'handover needs listen mode transparent, tproxy or quic' "$T/t.out"; then ok; else bad "handover on a proxy listener"; fi
    if ! tconf "listen 0.0.0.0:299 transparent handover proxy_protocol\n$HF" && grep -q 'handover needs' "$T/t.out"; then ok; else bad "handover with proxy_protocol"; fi
    if ! tconf 'listen 127.0.0.1:299 transparent handover\nfirewall yes\n' && grep -q 'handover needs' "$T/t.out"; then ok; else bad "handover on loopback"; fi
    if ! tconf "listen 0.0.0.0:299 transparent\n${HF}firewall_flowtable eth0\n" && grep -q 'firewall_flowtable needs a listener with the option handover' "$T/t.out"; then ok; else bad "a flowtable without handover"; fi
    if ! tconf "$HL${HF}firewall_flowtable eth0 eth1\n" && grep -q "'eth1' is one of firewall_interfaces" "$T/t.out"; then ok; else bad "a flowtable of the LAN's interface"; fi
    if ! tconf "${HL}firewall yes\nfirewall_interfaces br-lan*\nfirewall_flowtable br-lan0\n" && grep -q "'br-lan0' is one of firewall_interfaces" "$T/t.out"; then ok; else bad "a flowtable of an interface a prefix covers"; fi
    if ! tconf "${HL}firewall yes\nfirewall_interfaces any\nfirewall_flowtable eth0\n" && grep -q "'eth0' is one of firewall_interfaces" "$T/t.out"; then ok; else bad "a flowtable with any"; fi
    if tconf "$HL${HF}firewall_flowtable_trust box fw4\n"; then ok; else bad "firewall_flowtable_trust"; fi
    if ! tconf "$HL${HF}firewall_flowtable_trust inet:box\n" && grep -q "firewall_flowtable_trust 'inet:box': expected a table's name" "$T/t.out"; then ok; else bad "a table to trust with its family"; fi
    if ! tconf "listen 0.0.0.0:299 transparent\n${HF}firewall_flowtable_trust box\n" && grep -q 'firewall_flowtable_trust needs a listener' "$T/t.out"; then ok; else bad "a table to trust without handover"; fi
    if ! tconf "$HL${HF}firewall_flowtable eth*\n"; then ok; else bad "a flowtable of a prefix"; fi
    show() { "$BIN" system show -c "$T/t.conf" > "$T/show.$1"; }
    if tconf "$HL$HF" && show ho && [ "$(grep -c 'queue flags bypass to 29801$' "$T/show.ho")" = 2 ] &&
       grep -q 'ct label 125 jump handover$' "$T/show.ho" && grep -q 'nf_conntrack_acct=1' "$T/show.ho" && grep -q 'icmp, ipv6-icmp } accept$' "$T/show.ho" && ! grep -q flowtable "$T/show.ho"; then ok; else bad "the rules of handover"; fi
    if tconf "$HL${HF}firewall_flowtable eth0 eth2\n" && show ft && grep -q 'devices = { "eth0", "eth2" }' "$T/show.ft" &&
       grep -q 'ct label 126 flow add @handover$' "$T/show.ft"; then ok; else bad "the rules of firewall_flowtable"; fi
    if tconf "$(printf '%s' "$HL" | sed 's/ handover//g')$HF" && show no && ! grep -q 'handover\|queue\|ct label\|acct' "$T/show.no"; then ok; else bad "rules of handover without the option"; fi
else
    if ! tconf 'listen 0.0.0.0:299 transparent handover\nfirewall yes\nfirewall_interfaces eth1\n' && grep -q "built without the feature handover" "$T/t.out"; then ok; else bad "handover in a titer without it"; fi
fi
if ! tconf 'forwarding maybe\n' && grep -q 'expected no, ipv4, ipv6 or yes' "$T/t.out"; then ok; else bad "forwarding value"; fi
# A listener the firewall sends connections to (transparent, tproxy, quic) on a port of 1024 or above
# is refused by titer -t and at the start, naming the listener and a port below 1024 (any local user may bind the port
# while titer is down); not one below 1024, not without firewall yes, not a listener no firewall rule
# targets
LW='which any local user may bind while titer is not running'
lw() { ! tconf "$1" && grep -q "^titer: $T/t.conf: listener $2 ($3): .*port $4, $LW.*a port below 1024 is needed (such as $5 299)" "$T/t.out" && ! grep -q 'is valid' "$T/t.out"; }
nlw() { tconf "$1" && grep -q 'is valid' "$T/t.out" && ! grep -q "$LW" "$T/t.out"; }
if lw 'listen 0.0.0.0:8443 transparent name=lan\nfirewall yes\nfirewall_interfaces eth1\n' lan 'transparent 0.0.0.0:8443' 8443 tcp; then ok; else bad "a transparent listener on 8443 with firewall yes: not refused"; fi
if lw 'listen 0.0.0.0:4433 quic name=q\nfirewall yes\nfirewall_interfaces eth1\n' q 'quic 0.0.0.0:4433' 4433 udp; then ok; else bad "a quic listener on 4433 with firewall yes: not refused"; fi
if lw 'listen 0.0.0.0:9443 tproxy name=t\nfirewall yes\nfirewall_interfaces eth1\n' t 'tproxy 0.0.0.0:9443' 9443 tcp; then ok; else bad "a tproxy listener on 9443 with firewall yes: not refused"; fi
if lw 'listen 127.0.0.1:1024 transparent name=own\nfirewall yes\n' own 'transparent 127.0.0.1:1024' 1024 tcp; then ok; else bad "a loopback transparent listener on 1024 with firewall yes: not refused"; fi
if lw 'listen 0.0.0.0:299 transparent name=lan\nlisten 0.0.0.0:4433 quic name=q\nfirewall yes\nfirewall_interfaces eth1\n' q 'quic 0.0.0.0:4433' 4433 udp; then ok; else bad "a quic listener on 4433 beside a transparent one on 299: not refused"; fi
if nlw 'listen 0.0.0.0:299 transparent name=lan\nlisten 0.0.0.0:299 quic name=q\nlisten [::]:1023 transparent name=lan6\nfirewall yes\nfirewall_interfaces eth1\n'; then ok; else bad "listeners on 299 and 1023 with firewall yes: refused"; fi
if nlw 'listen 0.0.0.0:8443 transparent name=lan\nlisten 0.0.0.0:4433 quic name=q\n'; then ok; else bad "listeners on 8443 and 4433 without firewall: refused"; fi
if nlw 'listen 0.0.0.0:299 transparent name=lan\nlisten 127.0.0.1:3910 proxy name=p\nlisten 127.0.0.1:1080 socks name=s\nfirewall yes\nfirewall_interfaces eth1\n'; then ok; else bad "proxy and socks listeners on 3910 and 1080 with firewall yes: refused"; fi
# started OUT PID: true once OUT says started; false once PID ended without it. Waits on the event, not on a time:
# the bound (60 s) only ends a titer that never gets there, and then names the state of its threads, so that a start
# that is held says where (a start takes milliseconds; a fixed 10 s bound failed once with nothing to show)
started() {
    _i=0
    while [ $_i -lt 600 ]; do
        grep -q 'started' "$1" && return 0
        kill -0 "$2" 2> /dev/null || { grep -q 'started' "$1"; return; }
        sleep 0.1; _i=$((_i + 1))
    done
    printf '    not started after 60 s: %s\n' "$(for t in /proc/$2/task/*; do printf '%s:%s:%s ' "$(cat $t/comm)" \
        "$(cut -d' ' -f3 $t/stat)" "$(cat $t/wchan 2> /dev/null)"; done)"
    return 1
}
# the same refusal at the start (a loopback listener on a free port, as this user): titer ends with an error that names
# the listener and opens no listener (bounded: a titer that does start is ended after 60 s by started)
P=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')
printf 'listen 127.0.0.1:%s transparent name=own\nfirewall yes\n' "$P" > "$T/s.conf"
"$BIN" -c "$T/s.conf" > "$T/s.out" 2>&1 &
SP=$!
started "$T/s.out" $SP; st=$?
kill -TERM $SP 2> /dev/null; wait $SP; rc=$?
if [ $st != 0 ] && [ $rc != 0 ] && grep -q "listener own (transparent 127.0.0.1:$P): .*$LW" "$T/s.out" && \
   ! grep -q started "$T/s.out"; then ok; else bad "the start refuses the listener on port $P (rc $rc)"; sed 's/^/    /' "$T/s.out" | head -5; fi
# the journal is root's: a titer of another user (User=titer) whose open of it is refused starts without a warning
#; one that may read it still checks the firewall of this boot, and so does the root of a namespace
slog() {        # slog JOURNAL CONF [PREFIX...]: start, wait for "started" (started), stop; the log in $T/s2.out
    j=$1; c=$2; shift 2
    : > "$T/s2.out"
    env TITER_JOURNAL="$j" "$@" "$BIN" -c "$c" > "$T/s2.out" 2>&1 &
    sp=$!
    started "$T/s2.out" $sp; _st=$?
    kill -TERM $sp 2> /dev/null; wait $sp 2> /dev/null
    return $_st
}
HNL='has not loaded the table inet titer'
mkdir -m 711 "$T/jd"
printf '{"version":1,"changes":[]}\n' > "$T/jd/changes.json"
chmod 0000 "$T/jd/changes.json"
# a user other than the journal's owner on port 299 (a port of 1024 or above is refused with firewall yes): uid 1 of a
# user and network namespace with subordinate uids, whose ip_unprivileged_port_start is 0; titer, its configuration and
# the journal's directory are made reachable for that uid
if [ "$(id -u)" != 0 ] && unshare -rn --map-auto true 2> /dev/null; then
    chmod 711 "$T"
    cp "$BIN" "$T/titer-u"; chmod 755 "$T/titer-u"
    printf 'listen 127.0.0.1:299 transparent name=own\nfirewall yes\n' > "$T/u.conf"; chmod 644 "$T/u.conf"
    # asuser BIN -c CONF (as slog calls it): $T/titer-u as uid 1 with that configuration
    cat > "$T/asuser" << 'ASU'
#!/bin/sh
exec unshare -rn --map-auto sh -c 'echo 0 > /proc/sys/net/ipv4/ip_unprivileged_port_start &&
    exec setpriv --reuid=1 --regid=1 --clear-groups env TITER_JOURNAL="$1" "$2" -c "$3"' sh "$TITER_JOURNAL" "${0%/*}/titer-u" "$3"
ASU
    chmod 755 "$T/asuser"
    if slog "$T/jd/changes.json" "$T/u.conf" "$T/asuser" && grep -q started "$T/s2.out" && \
       ! grep -q 'system changes' "$T/s2.out" && ! grep -q "$HNL" "$T/s2.out"; then ok
    else bad "a start as a user the journal's mode refuses: a warning about the journal"; sed 's/^/    /' "$T/s2.out" | head -5; fi
    chmod 0644 "$T/jd/changes.json"
    if slog "$T/jd/changes.json" "$T/u.conf" "$T/asuser" && grep -q "warn.*$HNL" "$T/s2.out"; then ok
    else bad "a start as a user who reads the journal: no check of the firewall of this boot"; sed 's/^/    /' "$T/s2.out" | head -5; fi
    chmod 0600 "$T/jd/changes.json"
elif [ "$(id -u)" != 0 ]; then
    echo "SKIP: the starts as another user than the journal's (no subordinate uids for unshare --map-auto)"
fi
# the root of a namespace reads a journal of mode 0600 (its own file maps to uid 0 there) and makes the check
printf 'listen 127.0.0.1:299 transparent name=own\nfirewall yes\nuser root\n' > "$T/s3.conf"
chmod 0600 "$T/jd/changes.json"
if slog "$T/jd/changes.json" "$T/s3.conf" unshare -rn && grep -q "warn.*$HNL" "$T/s2.out"; then ok
else bad "a start as root: the journal of mode 0600 not read (no check of the firewall of this boot)"; sed 's/^/    /' "$T/s2.out" | head -5; fi
# as a user: nothing is changed
if ! TITER_JOURNAL=$T/j.json "$BIN" system apply -c "$T/t.conf" 2> "$T/t.out" && grep -q 'needs root' "$T/t.out"; then ok; else bad "apply as a user"; fi
echo "test_syschange (titer -t, user): $pass passed, $fail failed"
# a second uid (a service user's file) where subordinate uids exist, else root alone
if unshare -rmn --map-auto true 2> /dev/null; then MAP=--map-auto; else MAP=; fi
# root trusts a configuration only when every directory on its way is root's; in the namespace / and
# the directories above $T belong to an unmapped uid, so in.sh runs chrooted into a tmpfs of the namespace's root
# with the system's programs and $T bound in (tests/sysroot.sh)
mkdir -m 755 "$T.root"
trap 'rm -rf "$T" "$T.root"' EXIT
unshare -rmn $MAP --propagation private sh -c 'sh "$1/tests/sysroot.sh" "$2.root" "$2" && exec chroot "$2.root" /bin/sh "$2/in.sh" "$2"' \
    sh "$ROOT" "$T" || fail=$((fail + 1))
[ "$fail" = 0 ]
