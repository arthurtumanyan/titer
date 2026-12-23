#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
# The loopback addresses the integration tests bind to, on OpenBSD and FreeBSD (as root):
#   tests/bsd/loopback.sh up|down|check
# Linux answers on every address of 127.0.0.0/8 and lets a socket bind any of them; OpenBSD and FreeBSD bind only an
# address of an interface (EADDRNOTAVAIL otherwise). The tests use 127.0.0.2 to 127.0.9.254 as client sources (the
# admin endpoint's per-address limits, the TLS handshake budget of one address) and 127.10.1.1 to 127.10.16.1 (the
# addresses test_api_access.py trusts), so these are made aliases of lo0, each a /32: nothing else is routed, and
# down removes exactly them. check exits 1 when one is missing. LOOPBACK_IF names another loopback interface than lo0
# (OpenBSD: lo240 of routing domain 240, the tests then run with route -T 240 exec), so that a router's own lo0, whose
# addresses a pf anchor of titer.conf's firewall lists, stays as it is. 127.100.1.1 to 127.101.200.1: the sources of
# test_api_access.py's refused logins, a network of its own each.
set -u
op=${1:-check}
IF=${LOOPBACK_IF:-lo0}
os=$(uname -s)
addrs()
{
    for c in 0 1 2 3 4 5 6 7 8 9; do
        d=1
        [ $c = 0 ] && d=2
        e=254
        [ $c = 0 ] && e=255
        while [ $d -le $e ]; do
            echo 127.0.$c.$d
            d=$((d + 1))
        done
    done
    i=1
    while [ $i -le 16 ]; do
        echo 127.10.$i.1
        i=$((i + 1))
    done
    echo 127.9.9.9
    for b in 100 101; do
        i=1
        while [ $i -le 200 ]; do
            echo 127.$b.$i.1
            i=$((i + 1))
        done
    done
}
have()
{
    ifconfig "$IF" | awk '$1 == "inet" { print $2 }'
}
case $op in
up|down)
    [ "$(id -u)" = 0 ] || { echo "loopback.sh: $op needs root" >&2; exit 1; }
    cur=$(mktemp) || exit 1
    have > "$cur"
    n=0
    for a in $(addrs); do
        grep -qx "$a" "$cur"
        on=$?
        if [ $op = up ] && [ $on != 0 ]; then
            if [ "$os" = OpenBSD ]; then
                ifconfig "$IF" inet alias "$a" netmask 255.255.255.255 || exit 1
            else
                ifconfig "$IF" inet "$a/32" alias || exit 1
            fi
            n=$((n + 1))
        elif [ $op = down ] && [ $on = 0 ]; then
            ifconfig "$IF" inet "$a" -alias || exit 1
            n=$((n + 1))
        fi
    done
    rm -f "$cur"
    echo "loopback.sh: $op: $n address(es) changed on $IF"
    ;;
check)
    cur=$(mktemp) || exit 1
    have > "$cur"
    miss=0
    for a in $(addrs); do
        grep -qx "$a" "$cur" || miss=$((miss + 1))
    done
    rm -f "$cur"
    [ $miss = 0 ] && { echo "loopback.sh: every test address is on $IF"; exit 0; }
    echo "loopback.sh: $miss test address(es) missing on $IF (tests/bsd/loopback.sh up, as root)"
    exit 1
    ;;
*)
    echo "usage: tests/bsd/loopback.sh up|down|check" >&2
    exit 2
    ;;
esac
