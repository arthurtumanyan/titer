#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
# The system changes of titer and their removal with the package (titer(8) "SYSTEM CHANGES"), in a container of an
# image that runs systemd or OpenRC as init (packaging/docker-test.sh starts it), with the packages built for it in
# /out: a snapshot of the machine is taken before the installation, with a foreign nftables table present; then the
# package is installed, configured with firewall and forwarding for a tproxy, a quic and a transparent listener (IPv4:
# the IPv6 forms are those of tests/cli/test_syschange.sh),
# started and reloaded, the service is stopped (the redirects go, forwarding stays), titer system apply leaves
# changes as a crash would, and the package is removed: nft list
# ruleset, ip rule, ip route show table all and the forwarding sysctls must equal the snapshot, the
# foreign table byte for byte. Purge (deb; rpm and apk at the removal) removes the journal.
#
# usage (in the container): sh /src/packaging/test-journal.sh
set -u
ok()  { printf 'ok   %s\n' "$1"; }
bad() { printf 'FAIL %s\n' "$1"; }
check() { name=$1; shift; if "$@" > /tmp/check.out 2>&1; then ok "$name"; else bad "$name"; sed 's/^/    /' /tmp/check.out | head -10; fi; }
fwd() { cat /proc/sys/net/ipv4/ip_forward; }
J=/var/lib/titer/changes.json

if command -v dpkg > /dev/null 2>&1 && ls /out/titer_*.deb > /dev/null 2>&1; then
    kind=deb
    deps() { DEBIAN_FRONTEND=noninteractive apt-get -qq -y install nftables iproute2 > /dev/null; }
    install() { DEBIAN_FRONTEND=noninteractive apt-get -qq -y install "$(ls /out/titer_*.deb | head -1)"; }
    remove() { DEBIAN_FRONTEND=noninteractive apt-get -qq -y remove titer; }
    purge() { DEBIAN_FRONTEND=noninteractive apt-get -qq -y purge titer; }
elif command -v rpm > /dev/null 2>&1 && ls /out/titer-[0-9]*.rpm > /dev/null 2>&1; then
    kind=rpm
    deps() { dnf -y -q install nftables iproute > /dev/null; }
    install() { dnf -y -q --setopt=tsflags= install "$(ls /out/titer-[0-9]*.rpm | grep -v '\.src\.rpm$' | head -1)"; }
    remove() { dnf -y -q remove titer; }
    purge() { true; }
elif command -v apk > /dev/null 2>&1 && ls /out/titer-[0-9]*-r0.apk > /dev/null 2>&1; then
    kind=apk
    version=$(ls /out/titer-[0-9]*-r0.apk | head -1 | sed 's|.*/titer-||; s|-r0\.apk$||')
    cp /out/*.rsa.pub /etc/apk/keys/
    deps() { apk add -q nftables iproute2 > /dev/null; }
    install() { apk add -q "/out/titer-$version-r0.apk" "/out/titer-openrc-$version-r0.apk"; }
    remove() { apk del -q titer-openrc titer; }
    purge() { true; }
else
    bad "no package for this image in /out"
    exit 1
fi
if [ "$(cat /proc/1/comm)" = systemd ]; then
    svc() { systemctl "$1" titer; }
else
    svc() { rc-service titer "$1"; }
fi

check "the tools of the test installed (nftables, iproute2)" deps
echo 0 > /proc/sys/net/ipv4/ip_forward
echo 0 > /proc/sys/net/ipv6/conf/all/forwarding
# a table of another program, which titer never touches
nft -f - <<'EOF'
table inet mine {
	set guests { type ipv4_addr; elements = { 192.0.2.7 } }
	chain input {
		type filter hook input priority 10; policy accept;
		ip saddr @guests tcp dport 22 counter drop
	}
}
EOF
snapshot() {
    nft list ruleset
    for f in -4 -6; do ip $f rule; ip $f route show table all; done
    cat /proc/sys/net/ipv4/ip_forward /proc/sys/net/ipv6/conf/all/forwarding
}
snapshot > /tmp/before
nft list table inet mine > /tmp/mine-before

check "install $kind" install
check "titer has the feature firewall" sh -c 'titer -V | grep -q "^features:.* firewall"'
mkdir -p /etc/titer
cat > /etc/titer/titer.conf <<'EOF'
listen 0.0.0.0:9443 tproxy name=lan
listen 0.0.0.0:4433 quic name=quic
listen 127.0.0.1:8444 transparent name=local
firewall yes
firewall_interfaces any
forwarding ipv4
default allow
admin_socket /run/titer/titer.sock
pid_file /run/titer/titer.pid
EOF
chmod 644 /etc/titer/titer.conf
if [ "$kind" = apk ]; then
    echo 'TITER_CAPABILITIES="^cap_net_bind_service,^cap_net_admin"' >> /etc/conf.d/titer
else
    mkdir -p /etc/systemd/system/titer.service.d
    printf '[Service]\nAmbientCapabilities=CAP_NET_BIND_SERVICE CAP_NET_ADMIN\nCapabilityBoundingSet=CAP_NET_BIND_SERVICE CAP_NET_ADMIN\n' \
        > /etc/systemd/system/titer.service.d/tproxy.conf
    systemctl daemon-reload
fi
check "the service starts with firewall yes" svc restart
check "the table inet titer is loaded" nft list table inet titer
check "the policy rule of TPROXY" sh -c 'ip -4 rule | grep -q "fwmark 0x7469 lookup 29801"'
check "forwarding is on" test "$(fwd)" = 1
check "titerctl changes lists the journal" sh -c 'titerctl changes | grep -q "nftables table inet titer (titer /etc/titer/titer.conf, this boot)"'
check "the service's reload applies again" svc reload
check "... and the journal still has its 4 changes (forwarding, route, rule, table)" sh -c 'test "$(titerctl changes | grep -c "^ *[0-9]*\. ")" = 4'

svc stop > /dev/null 2>&1
check "the service's stop takes the table back" sh -c '! nft list table inet titer'
check "... and the policy rule" sh -c '! ip -4 rule | grep -q 0x7469'
check "... keeps forwarding" test "$(fwd)" = 1
# changes as a titer that crashed leaves them: made, recorded, never taken back by a stop
check "titer system apply (left as after a crash)" titer system apply -c /etc/titer/titer.conf

check "remove $kind" remove
# apk: titer-openrc's pre-deinstall takes them back; bounded wait for a background step all the same (10 s)
i=0
while [ -s "$J" ] && [ $i -lt 100 ]; do i=$((i + 1)); sleep 0.1; done
snapshot > /tmp/after
if cmp -s /tmp/before /tmp/after; then ok "after the removal: ruleset, rules, routes and sysctls as before"
else bad "after the removal: the machine differs from the snapshot"; diff /tmp/before /tmp/after | head -40; fi
nft list table inet mine > /tmp/mine-after
check "the foreign table inet mine byte for byte as before" cmp -s /tmp/mine-before /tmp/mine-after
check "the journal holds no change" sh -c "! [ -s $J ] || ! grep -q '\"kind\"' $J"
check "purge $kind" purge
check "no journal after the purge" sh -c "! [ -e $J ]"
