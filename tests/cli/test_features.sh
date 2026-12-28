#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
# Build-time features (make FEATURES=...): titer -V names exactly the features built; for every
# feature, a configuration that uses it is accepted by titer -t when it was built and refused
# with "built without NAME" when it was not; titerctl without the admin feature says so.
#
# usage: tests/cli/test_features.sh path/to/titer "FEATURES THAT WERE BUILT"
# proves: F-FEATURES
T=$(realpath "$1")
BUILT=" $2 "
pass=0 fail=0
umask 022    # the files of the test must not be writable by group or others, whatever the umask
tmp=$(mktemp -d "${TITER_TEST_TMP:-/tmp}/titer-feat.XXXXXX")
trap 'rm -rf "$tmp"' EXIT

ok()  { pass=$((pass + 1)); }
bad() { fail=$((fail + 1)); printf 'FAIL: %s\n' "$*"; [ -n "${TITER_FAIL_FAST:-}" ] && exit 1; }

want=$(echo $2 | tr ' ' '\n' | sort | paste -sd' ' -)
got=$("$T" -V | sed -n 's/^features: //p' | tr ' ' '\n' | sort | paste -sd' ' -)
[ "$got" = "${want:-minimal}" ] && ok || bad "titer -V lists '$got', built: '${want:-minimal}'"

# feature | titer.conf lines (\n separated) | rules (\n separated)
echo "ads.example" > "$tmp/ads.txt"
cases=(
  "ja4||ja4 t13d* -> deny"
  "lists|list ads $tmp/ads.txt|hostlist ads -> deny"
  "netsrc|source_interval 5s\nsource_timeout 1s\nredis_channel titer:x|* -> allow"
  "classifier|classifier /run/c.sock\nclassifier_ttl 5s|* -> bind classifier"
  "balance|health_check off|* -> upstream 10.0.0.1:1,10.0.0.2:1 lb rr"
  "via||* -> via socks5://127.0.0.1:1080"
  "ratelimit||* -> ratelimit 1mbit"
  "proxyproto||* -> upstream 10.0.0.1:1 proxy_protocol v2"
  "account|account_max 10\naccount_interval 5s\naccount_clients no|* -> allow"
  "admin|admin 127.0.0.1:9\nadmin_socket $tmp/c.sock|* -> allow"
  "events|events unix:/run/x.sock\naccount_redis redis://h/1/p|* -> allow"
  "headers||* -> header anonymous response remove Server"
  "upgrade|upgrade_timeout 30s|* -> allow"
  "dns|dns_upstream 10.0.0.53|* -> allow"
  "firewall|forwarding ipv4|* -> allow"
  "pages|pages_host pages.example.internal|* -> allow"
)
echo "u:p" > "$tmp/users"
for c in "${cases[@]}"; do
    f=${c%%|*}; rest=${c#*|}; conf=${rest%%|*}; rules=${rest#*|}
    if [ "$f" = events ] && [[ $BUILT != *" account "* ]]; then
        conf="events unix:/run/x.sock"                # account_redis also needs the account feature
    fi
    printf 'listen 127.0.0.1:18443 transparent\nrules %s\n' "$tmp/r.conf" > "$tmp/c.conf"
    [ -n "$conf" ] && printf '%b\n' "$conf" >> "$tmp/c.conf"
    printf '%b\n' "$rules" > "$tmp/r.conf"
    out=$("$T" -t -c "$tmp/c.conf" 2>&1); rc=$?
    if [[ $BUILT == *" $f "* ]]; then
        [ $rc -eq 0 ] && ok || bad "feature $f built, but its configuration is refused: $out"
    else
        [ $rc -eq 1 ] && [[ $out == *"this titer was built without $f (make FEATURES=...)"* ]] && ok ||
            bad "feature $f not built: want 'built without $f', got (exit $rc): $out"
    fi
done
# listen option proxy_protocol
printf 'listen 127.0.0.1:18443 transparent proxy_protocol\n' > "$tmp/c.conf"
out=$("$T" -t -c "$tmp/c.conf" 2>&1); rc=$?
if [[ $BUILT == *" proxyproto "* ]]; then [ $rc -eq 0 ] && ok || bad "listen proxy_protocol refused: $out"
else [[ $rc -eq 1 && $out == *"built without proxyproto"* ]] && ok || bad "listen proxy_protocol: $out"; fi
# listen option handover: the first bytes read while the kernel forwards the connection
printf 'listen 0.0.0.0:299 transparent handover\n' > "$tmp/c.conf"
[[ $BUILT == *" firewall "* ]] && printf 'firewall yes\nfirewall_interfaces lan0\n' >> "$tmp/c.conf"
out=$("$T" -t -c "$tmp/c.conf" 2>&1); rc=$?
if [[ $BUILT == *" handover "* ]]; then [ $rc -eq 0 ] && ok || bad "listen handover refused: $out"
else [[ $rc -eq 1 && $out == *"built without handover"* ]] && ok || bad "listen handover: $out"; fi
# listen mode proxy
printf 'listen 127.0.0.1:18443 proxy\n' > "$tmp/c.conf"
out=$("$T" -t -c "$tmp/c.conf" 2>&1); rc=$?
if [[ $BUILT == *" httpproxy "* ]]; then [ $rc -eq 0 ] && ok || bad "listen proxy refused: $out"
else [[ $rc -eq 1 && $out == *"built without httpproxy"* ]] && ok || bad "listen proxy: $out"; fi
# listen mode socks
printf 'listen 127.0.0.1:18443 socks\n' > "$tmp/c.conf"
out=$("$T" -t -c "$tmp/c.conf" 2>&1); rc=$?
if [[ $BUILT == *" socks "* ]]; then [ $rc -eq 0 ] && ok || bad "listen socks refused: $out"
else [[ $rc -eq 1 && $out == *"built without socks"* ]] && ok || bad "listen socks: $out"; fi
# listen mode dns
printf 'listen 127.0.0.1:18453 dns\ndns_upstream 10.0.0.53\n' > "$tmp/c.conf"
out=$("$T" -t -c "$tmp/c.conf" 2>&1); rc=$?
if [[ $BUILT == *" dns "* ]]; then [ $rc -eq 0 ] && ok || bad "listen dns refused: $out"
else [[ $rc -eq 1 && $out == *"listen mode 'dns': this titer was built without dns"* ]] && ok || bad "listen dns: $out"; fi
# listen mode quic
printf 'listen 127.0.0.1:18443 quic\n' > "$tmp/c.conf"
out=$("$T" -t -c "$tmp/c.conf" 2>&1); rc=$?
if [[ $BUILT == *" quic "* ]]; then [ $rc -eq 0 ] && ok || bad "listen quic refused: $out"
else [[ $rc -eq 1 && $out == *"listen mode 'quic': this titer was built without quic"* ]] && ok || bad "listen quic: $out"; fi
# logins: either explicit proxy
printf 'listen 127.0.0.1:18443 transparent\nrules %s\nproxy_users %s\nopen_proxy no\n' "$tmp/r.conf" "$tmp/users" > "$tmp/c.conf"
printf 'connect_mismatch yes -> deny\n' > "$tmp/r.conf"
out=$("$T" -t -c "$tmp/c.conf" 2>&1); rc=$?
if [[ $BUILT == *" httpproxy "* || $BUILT == *" socks "* ]]; then [ $rc -eq 0 ] && ok || bad "proxy_users refused: $out"
else [[ $rc -eq 1 && $out == *"built without httpproxy and socks (make FEATURES=...)"* ]] && ok || bad "proxy_users: $out"; fi
printf 'listen 127.0.0.1:18443 transparent\nrules %s\n' "$tmp/r.conf" > "$tmp/c.conf"
out=$("$T" -t -c "$tmp/c.conf" 2>&1); rc=$?
# connect_mismatch: every build (transparent and tproxy listeners check it too)
[ $rc -eq 0 ] && ok || bad "connect_mismatch refused: $out"
# titerctl
ln -s "$T" "$tmp/titerctl"
out=$("$tmp/titerctl" -s "$tmp/none.sock" stats 2>&1); rc=$?
if [[ $BUILT == *" admin "* ]]; then [[ $rc -eq 2 && $out == *"No such file"* ]] && ok || bad "titerctl: $out"
else [[ $rc -eq 2 && $out == *"built without admin"* ]] && ok || bad "titerctl without admin: $out"; fi
# titerctl upgrade with the admin feature but without upgrade: refused by name, nothing started
# (with upgrade it is tested by tests/integ/test_upgrade.py)
if [[ $BUILT == *" admin "* && $BUILT != *" upgrade "* ]]; then
    printf 'listen 127.0.0.1:18443 transparent\nadmin_socket %s\nworkers 1\n' "$tmp/a.sock" > "$tmp/c.conf"
    "$T" -c "$tmp/c.conf" 2>"$tmp/err" & tp=$!
    for _ in $(seq 100); do [ -S "$tmp/a.sock" ] && break; sleep 0.05; done
    out=$("$tmp/titerctl" -s "$tmp/a.sock" upgrade 2>&1); rc=$?
    [[ $rc -eq 1 && $out == *"upgrade: this titer was built without upgrade (make FEATURES=...)"* ]] && ok ||
        bad "titerctl upgrade without upgrade: (exit $rc) $out"
    kill $tp; wait $tp; rc=$?
    [ $rc -eq 0 ] && [ -z "$(pgrep -P $$ -f "$T -c")" ] && ok || bad "titer after titerctl upgrade: exit $rc, $(cat "$tmp/err")"
fi
# the deny modes of every build, written back by --match
printf 'listen 127.0.0.1:18443 transparent\nrules %s\n' "$tmp/rd.conf" > "$tmp/c.conf"
printf 'host a.example -> deny\nhost b.example -> deny close\nhost c.example -> deny alert\nhost d.example -> deny reset\n' \
    > "$tmp/rd.conf"
out=$("$T" -c "$tmp/c.conf" -m "host b.example proto tls" 2>&1)
[[ $out == *"rule 2"* && $out == *"deny close"* ]] && ok || bad "deny close in --match: $out"
# a configuration without optional features works in every build
printf 'listen 127.0.0.1:18443 transparent\nrules %s\n' "$tmp/r.conf" > "$tmp/c.conf"
printf 'host a.example -> deny\nhost b.example -> upstream 10.0.0.1:443\n* -> allow\n' > "$tmp/r.conf"
out=$("$T" -t -c "$tmp/c.conf" 2>&1) && [[ $out == *"is valid"* ]] && ok || bad "core configuration: $out"

echo "tests/cli/test_features.sh: $pass/$((pass + fail)) checks passed"
[ $fail -eq 0 ]
