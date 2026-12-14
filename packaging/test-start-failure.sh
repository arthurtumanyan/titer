#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
# A start of the service that fails after titer system apply leaves the machine as before (titer(8) "SYSTEM
# CHANGES"): run as root in a container whose init is OpenRC (Alpine, packaging/docker-test.sh) or procd
# (OpenWrt, packaging/openwrt-start-failure.sh), with the packages built for it in /out. A snapshot is taken before: nft
# list ruleset, the policy rules and routes of IPv4 and IPv6 and the forwarding sysctls. titer.conf then has firewall
# yes with IPv4 and IPv6 tproxy listeners (the table inet titer, the policy rules and local routes of TPROXY) and a
# proxy listener on an address the machine does not have: titer -t accepts it, the start applies the changes and
# titer ends at the bind. After the failed start and after a stop the snapshot equals the one before. Then a titer
# killed while it runs (a crash) and a stop: the snapshot equals the one before. Under OpenRC also a titer of the same
# titer.conf started by hand: a failed start of the service and a stop leave its changes alone. procd starts a second
# titer of the same titer.conf beside one started by hand (the listeners share their ports, SO_REUSEPORT), so that
# case is OpenRC's only.
#
# usage (in the container): sh /src/packaging/test-start-failure.sh [PACKAGE]   (default: titer)
#   INIT_SCRIPT=FILE puts FILE in place of the package's init script (the script of another tree, the packages kept)
# proves: F-SYSCHANGE
set -u
W=/tmp/startfail
mkdir -p "$W"
fail=0
ok()  { printf 'ok   %s\n' "$1"; }
bad() { printf 'FAIL %s\n' "$1"; fail=1; }
check() { name=$1; shift; if "$@" > "$W/check.out" 2>&1; then ok "$name"; else bad "$name"; sed 's/^/    /' "$W/check.out" | head -20; fi; }
# waits up to $1 tenths of a second for a command to succeed (OpenWrt's BusyBox sleep takes whole seconds: there
# $1 / 10 seconds)
if sleep 0.1 2> /dev/null; then
    wait_for() { n=$1; shift; i=0; until "$@" > /dev/null 2>&1; do i=$((i + 1)); [ $i -lt "$n" ] || return 1; sleep 0.1; done; }
else
    wait_for() { n=$(($1 / 10 + 1)); shift; i=0; until "$@" > /dev/null 2>&1; do i=$((i + 1)); [ $i -lt "$n" ] || return 1; sleep 1; done; }
fi
PKG=${1:-titer}
CONF=/etc/titer/titer.conf

if [ -f /etc/openwrt_release ]; then
    init=procd run=/var/run/titer
    if command -v apk > /dev/null 2>&1; then
        pkgfile=$(ls /out/"$PKG"-[0-9]*.apk 2> /dev/null | head -1)
        install() { apk add -q --allow-untrusted "$pkgfile"; }
    else
        pkgfile=$(ls /out/"$PKG"_[0-9]*.ipk 2> /dev/null | head -1)
        install() { opkg install "$pkgfile"; }
    fi
    initd=/etc/init.d/titer
    svc() { /etc/init.d/titer "$1"; }
elif command -v rc-service > /dev/null 2>&1; then
    init=openrc run=/run/titer
    pkgfile=$(ls /out/"$PKG"-[0-9]*-r0.apk 2> /dev/null | head -1)
    version=$(basename "$pkgfile" | sed "s/^$PKG-//; s/\.apk\$//")
    install() { cp /out/*.rsa.pub /etc/apk/keys/ && apk add -q nftables iproute2 "$pkgfile" "/out/titer-openrc-$version.apk"; }
    initd=/etc/init.d/titer
    svc() { rc-service titer "$1"; }
else
    echo "FAIL neither OpenRC nor procd"; exit 1
fi
[ -n "$pkgfile" ] || { echo "FAIL no $PKG package in /out"; exit 1; }
echo "=== start failure ($init): $pkgfile${INIT_SCRIPT:+, init script $INIT_SCRIPT}"
check "install $pkgfile" install
if [ -n "${INIT_SCRIPT:-}" ]; then
    check "the init script $INIT_SCRIPT in place" sh -c "cp $INIT_SCRIPT $initd && chmod 755 $initd"
fi
# the service as the package leaves it, stopped
svc stop > /dev/null 2>&1
if [ $init = procd ]; then
    # the services that rewrite addresses and routes while the test runs (DHCP, router advertisements, time) are
    # stopped; then the network has settled: two listings two seconds apart alike, no address tentative (bounded: 60 s)
    for s in dnsmasq odhcpd sysntpd; do [ ! -x /etc/init.d/$s ] || /etc/init.d/$s stop > /dev/null 2>&1; done
    net() { ip -6 addr; ip -4 addr; ip -6 route show table all; ip -4 route show table all; }
    i=0
    while :; do
        net > "$W/net.1"; sleep 2; net > "$W/net.2"
        cmp -s "$W/net.1" "$W/net.2" && ! grep -q tentative "$W/net.2" && break
        i=$((i + 1)); [ $i -lt 30 ] || { echo "FAIL the network of OpenWrt did not settle"; break; }
    done
    # the wait of a start for titer (titer.init start_wait): 5 s instead of 30
    uci set titer.main.start_wait=5 && uci commit titer
fi
# IPv6 on the loopback (Docker turns it off in a container), for the IPv6 tproxy listener's policy rule and route
echo 0 > /proc/sys/net/ipv6/conf/lo/disable_ipv6
check "IPv6 on the loopback" wait_for 50 sh -c 'ip -6 addr show dev lo | grep -q "inet6 ::1/128"'

snapshot() {
    nft list ruleset | sed 's/counter packets [0-9]* bytes [0-9]*/counter/; s/^/nft /'
    for f in -4 -6; do
        ip $f rule | sed "s/^/rule$f /"
        ip $f route show table all | sed "s/^/route$f /"
    done
    for k in net.ipv4.ip_forward net.ipv6.conf.all.forwarding net.ipv6.conf.default.forwarding \
            net.ipv4.conf.all.forwarding net.ipv4.conf.all.route_localnet net.ipv4.conf.all.rp_filter \
            net.ipv4.conf.all.src_valid_mark; do
        printf 'sysctl %s %s\n' "$k" "$(cat /proc/sys/$(echo $k | tr . /) 2> /dev/null)"
    done
}
snapshot | sort > "$W/snap.before"
check "the snapshot before has no titer" sh -c "! grep -q titer $W/snap.before"
# the snapshot now equals the one before; the difference is printed
same() {
    snapshot | sort > "$W/snap.now"
    cmp -s "$W/snap.before" "$W/snap.now" && return 0
    diff "$W/snap.before" "$W/snap.now" 2> /dev/null || { echo "before:"; cat "$W/snap.before"; echo "now:"; cat "$W/snap.now"; }
    return 1
}
loaded() { nft list table inet titer > /dev/null 2>&1; }

{
    echo "listen 0.0.0.0:9443 tproxy name=lan"
    echo "listen [::]:9445 tproxy name=lan6"
    echo "firewall yes"
    echo "firewall_interfaces any"
    echo "default allow"
    echo "admin_socket $run/titer.sock"
    echo "pid_file $run/titer.pid"
    [ $init != procd ] || echo "user titer"
} > "$W/good.conf"
# 198.51.100.1 (TEST-NET-2) is no address of the container: the bind fails at the start, after titer system apply
{ cat "$W/good.conf"; echo "listen 198.51.100.1:3911 proxy name=gone"; echo "open_proxy yes"; } > "$W/bad.conf"
cp "$W/bad.conf" "$CONF"
chmod 644 "$CONF"
if [ $init = openrc ]; then
    echo 'TITER_CAPABILITIES="^cap_net_bind_service,^cap_net_admin"' >> /etc/conf.d/titer
    check "titer -t accepts the configuration (as titer's user)" su -s /bin/sh titer -c "titer -t -c $CONF"
else
    check "titer -t accepts the configuration" titer -t -c "$CONF"
fi

# ---- a start that fails after titer system apply ----------------------------------------------------------------
check "the start fails (titer cannot bind 198.51.100.1:3911)" sh -c "! $initd start"
check "... titer logged the bind" wait_for 50 sh -c 'logread 2> /dev/null | grep -q "198.51.100.1:3911: bind" || grep -q "198.51.100.1:3911: bind" /var/log/messages'
check "after the failed start: the snapshot equals the one before" wait_for 50 same
check "... no titer runs" sh -c '! pidof titer'
svc stop > /dev/null 2>&1
check "after the stop: the snapshot equals the one before" same

# ---- a titer that crashed, then a stop --------------------------------------------------------------------------
cp "$W/good.conf" "$CONF"
check "the service starts with the listener taken out" svc start
check "... titer runs (its pid file)" wait_for 100 sh -c "kill -0 \$(cat $run/titer.pid)"
check "... the table inet titer is loaded" loaded
check "titer killed (SIGKILL)" sh -c "kill -9 \$(cat $run/titer.pid)"
svc stop > /dev/null 2>&1
check "after the crash and the stop: the snapshot equals the one before" same
check "... no titer runs" wait_for 50 sh -c '! pidof titer'

# ---- another titer of titer.conf runs (OpenRC) ------------------------------------------------------------------
if [ $init = openrc ]; then
    check "titer system apply and a titer of titer.conf started by hand" sh -c "titer system apply -c $CONF && { titer -c $CONF > $W/hand.log 2>&1 & }"
    check "... it runs (its pid file)" wait_for 100 sh -c "kill -0 \$(cat $run/titer.pid)"
    hand=$(cat $run/titer.pid 2> /dev/null)
    check "the start of the service fails beside it" sh -c "! rc-service titer start"
    check "... the table inet titer stays (the titer by hand's)" loaded
    check "... the titer by hand runs" kill -0 "$hand"
    rc-service titer stop > /dev/null 2>&1
    check "after the stop: the table inet titer stays" loaded
    kill "$hand" 2> /dev/null
    check "the titer by hand ended" wait_for 100 sh -c "! kill -0 $hand"
    check "titer system undo --stop takes its changes back" titer system undo --stop -c "$CONF"
    check "... the snapshot equals the one before" same
fi
exit $fail
