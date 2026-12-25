#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
# The low-port cleanup of the package scripts through a real package upgrade: the deb's
# postinst and the rpm's %post run titer system undo --low-port when an earlier version is installed, so that a
# redirect an earlier release loaded to a listener port of 1024 or above (a warning then, refused since) does not
# outlive the upgrade, while the rules a running titer serves stay.
# DIR holds the packages of this tree (titer_*.deb or titer-*.rpm, built by packaging/container-build.sh), OLDDIR
# those of a tree before the refusal (commit fe051884, the parent of 1e4c710f; the same build). Both are installed in
# a container that boots systemd (image titer-lowport:debian-13 or titer-lowport:fedora, made once; no network is
# needed by the steps themselves apart from the dependencies of the old package):
#   1. the old package installed, titer.conf with `firewall yes` and a transparent listener on 8443, titer.service
#      started (the redirect to :8443 loaded by the old release), then killed (kill -9, Restart=no): the redirect
#      stays, no process holds the port; a foreign nftables table beside it
#   2. the package of this tree installed over it (dpkg -i; rpm -U --replacepkgs: the same version, so the scripts
#      run as at an upgrade): the upgrade succeeds and reports the firewall taken back, no redirect to :8443 remains
#      anywhere in the ruleset, `titer system status` lists no change of the firewall, the foreign table is
#      unchanged byte for byte
#   3. a second configuration (titer@lab, a transparent listener on 299) served by a running titer: its redirect to
#      :299 is loaded and the port held; the package installed over itself once more: the redirect and the running
#      unit stay, the upgrade reports nothing taken back
# The preconditions of step 1 are checks too (the redirect loaded, no holder), so that "no redirect remains" is not
# vacuous. LOWPORT_MUTANT=1 installs, in step 2, a package of this tree whose script lacks the cleanup call (deb:
# dpkg-deb; rpm: rpmrebuild): the checks of step 2 fail then, which shows that they test the cleanup.
#   packaging/test-lowport-upgrade.sh DIR OLDDIR      (exit 77 without docker or when the image could not be built)
# proves: F-PKG-LOWPORT-UPGRADE
set -u
DIR=$(realpath "${1:-}" 2> /dev/null) && OLD=$(realpath "${2:-}" 2> /dev/null) || { echo "usage: $0 DIR OLDDIR"; exit 2; }
if ls "$DIR"/titer_*.deb "$OLD"/titer_*.deb > /dev/null 2>&1; then
    kind=deb; base=debian:13; tag=debian-13
    prep='apt-get update -q && apt-get install -y -q --no-install-recommends systemd adduser procps nftables iproute2 ca-certificates && apt-get clean'
elif ls "$DIR"/titer-[0-9]*.rpm "$OLD"/titer-[0-9]*.rpm > /dev/null 2>&1; then
    kind=rpm; base=fedora:latest; tag=fedora
    prep='dnf -y -q install systemd procps-ng util-linux logrotate findutils nftables iproute rpmrebuild rpm-build && dnf clean all'
else
    echo "usage: $0 DIR OLDDIR (each with titer_*.deb, or titer-*.rpm)"; exit 2
fi
command -v docker > /dev/null 2>&1 && docker info > /dev/null 2>&1 || exit 77
ROOT=$(cd "$(dirname "$0")/.." && pwd)
IMG=titer-lowport:$tag
if ! docker image inspect "$IMG" > /dev/null 2>&1; then
    printf 'FROM %s\nRUN %s\n' "$base" "$prep" | docker build -q --memory 1g -t "$IMG" - > /dev/null 2>&1 ||
        { echo "skip: the image $IMG could not be built"; exit 77; }
fi
T=$(mktemp -d)
name=titer-lowport-$$
trap 'docker rm -f $name > /dev/null 2>&1; rm -rf "$T"' EXIT
if [ $kind = deb ]; then
    cp "$(ls "$DIR"/titer_*.deb | head -1)" "$T/new.deb"
    cp "$(ls "$OLD"/titer_*.deb | head -1)" "$T/old.deb"
else
    cp "$(ls "$DIR"/titer-[0-9]*.rpm | grep -v '\.src\.rpm$' | head -1)" "$T/new.rpm"
    cp "$(ls "$OLD"/titer-[0-9]*.rpm | grep -v '\.src\.rpm$' | head -1)" "$T/old.rpm"
fi
cat > "$T/run.sh" << 'EOS'
set -u
kind=$1 mutant=${2:-0}
fails=0 oks=0
check() { d=$1; shift; if "$@" > /tmp/check.out 2>&1; then echo "ok   $d"; oks=$((oks + 1)); else echo "FAIL $d"; sed 's/^/    /' /tmp/check.out | head -8; fails=$((fails + 1)); fi; }
wait_for() { n=$1; shift; i=0; until "$@" > /dev/null 2>&1; do i=$((i + 1)); [ $i -lt "$n" ] || return 1; sleep 0.1; done; }
# a listening TCP socket on the port (hexadecimal, as /proc/net/tcp prints it): 8443 is 20FB, 299 is 012B
held() { grep -qi ":$1 [0-9A-F:]* 0A " /proc/net/tcp /proc/net/tcp6; }
redirect() { nft list table inet titer 2> /dev/null | grep -q "redirect to :$1\$"; }
step() { "$@" > /tmp/step.log 2>&1; r=$?; sed 's/^/    | /' /tmp/step.log; return $r; }
rm -f /usr/sbin/policy-rc.d
if [ $kind = deb ]; then
    export DEBIAN_FRONTEND=noninteractive
    install_old() { apt-get -qq -y install /t/old.deb; }
    upgrade() { dpkg -i --force-confold "$1"; }
    mkmutant() {
        rm -rf /tmp/m && dpkg-deb -R /t/new.deb /tmp/m &&
        test "$(grep -c '^    titer_lowport$' /tmp/m/DEBIAN/postinst)" = 1 &&
        sed -i 's/^    titer_lowport$/    true/' /tmp/m/DEBIAN/postinst &&
        dpkg-deb -b /tmp/m /tmp/mutant.deb > /dev/null
    }
    NEW=/t/new.deb MUT=/tmp/mutant.deb
else
    install_old() { dnf -y -q --disablerepo=* --setopt=install_weak_deps=False install /t/old.rpm; }
    upgrade() { rpm -U --replacepkgs --nosignature "$1"; }
    mkmutant() {
        rm -rf /tmp/mrb && mkdir /tmp/mrb &&
        rpmrebuild -p --notest-install --directory=/tmp/mrb --change-spec-post 'sed "s/^    titer_lowport\$/    true/"' /t/new.rpm > /tmp/rebuild.log 2>&1 &&
        m=$(find /tmp/mrb -name 'titer-[0-9]*.rpm' | head -1) && test -n "$m" && cp "$m" /tmp/mutant.rpm &&
        test "$(rpm -qp --scripts /t/new.rpm | grep -c '^    titer_lowport$')" = 1 &&
        test "$(rpm -qp --scripts /tmp/mutant.rpm | grep -c '^    titer_lowport$')" = 0
    }
    NEW=/t/new.rpm MUT=/tmp/mutant.rpm
fi
# a foreign table of another program, which titer never touches
nft -f - << 'EOF'
table inet mine {
	set guests { type ipv4_addr; elements = { 192.0.2.7 } }
	chain input {
		type filter hook input priority 10; policy accept;
		ip saddr @guests tcp dport 22 counter drop
	}
}
EOF
nft list table inet mine > /tmp/mine-before

# ---- 1. the earlier release, its redirect to :8443 loaded and its titer gone as after a crash
check "the package before the refusal installed" step install_old
mkdir -p /etc/systemd/system/titer.service.d /etc/systemd/system/titer@.service.d
printf '[Service]\nRestart=no\n' > /etc/systemd/system/titer.service.d/norestart.conf
printf '[Service]\nRestart=no\n' > /etc/systemd/system/titer@.service.d/norestart.conf
systemctl daemon-reload
# the package starts the service with its own titer.conf (the debs start an enabled unit): stopped first, its rules go
check "the service of the installation stopped, its rules taken back" sh -c 'systemctl stop titer && ! nft list table inet titer'
cat > /etc/titer/titer.conf << 'EOF'
listen 0.0.0.0:8443 transparent name=lan
firewall yes
firewall_interfaces any
default allow
admin_socket /run/titer/titer.sock
pid_file /run/titer/titer.pid
EOF
chmod 644 /etc/titer/titer.conf
check "titer.service started with firewall yes (the earlier release only warns of the port)" systemctl start titer
check "the redirect to :8443 loaded" wait_for 100 sh -c 'nft list table inet titer | grep -q "redirect to :8443$"'
p=$(systemctl show -p MainPID --value titer.service)
[ "${p:-0}" -gt 0 ] && kill -9 "$p"      # never kill -9 0
check "the main process gone (kill -9), the unit not active" wait_for 100 sh -c '! systemctl is-active -q titer.service'
check "precondition: the redirect to :8443 still loaded" redirect 8443
check "precondition: no process holds port 8443" sh -c '! grep -qi ":20FB [0-9A-F:]* 0A " /proc/net/tcp /proc/net/tcp6'

# ---- 2. the upgrade to the package of this tree
target=$NEW
if [ "$mutant" = 1 ]; then
    check "the package of this tree without the cleanup call made" mkmutant
    target=$MUT
fi
step upgrade "$target" > /tmp/upgrade.log 2>&1; r=$?; cat /tmp/upgrade.log
check "the upgrade succeeds" test $r = 0
check "the upgrade reports the firewall of port 8443 taken back" sh -c 'grep -q "sent connections to a port of 1024 or above" /tmp/upgrade.log && grep -q "taken back" /tmp/upgrade.log'
check "no redirect to :8443 remains in the ruleset" sh -c '! nft list ruleset | grep -q "redirect to :8443"'
check "table inet titer gone" sh -c '! nft list table inet titer'
check "titer system status lists no firewall change" sh -c '! titer system status | grep -q "inet titer"'
check "the foreign table unchanged byte for byte" sh -c 'nft list table inet mine | cmp - /tmp/mine-before'

# ---- 3. a second configuration served by a running titer on 299 keeps its rules
if [ "$mutant" != 1 ]; then
    sed -e 's/:8443 transparent name=lan/:299 transparent name=lab/' -e 's,/run/titer/,/run/titer-lab/,' /etc/titer/titer.conf > /etc/titer/lab.conf
    chmod 644 /etc/titer/lab.conf
    systemctl reset-failed titer.service 2> /dev/null
    check "titer@lab started (a transparent listener on port 299)" systemctl start titer@lab
    check "its redirect to :299 loaded and the port held" wait_for 100 sh -c 'nft list table inet titer | grep -q "redirect to :299$" && grep -qi ":012B [0-9A-F:]* 0A " /proc/net/tcp /proc/net/tcp6'
    step upgrade "$NEW" > /tmp/upgrade2.log 2>&1; r=$?; cat /tmp/upgrade2.log
    check "the second upgrade succeeds" test $r = 0
    check "the redirect to :299 stays" wait_for 50 sh -c 'nft list table inet titer | grep -q "redirect to :299$"'
    check "titer@lab still active" wait_for 100 systemctl is-active -q titer@lab.service
    check "the second upgrade reports nothing taken back" sh -c '! grep -q "taken back" /tmp/upgrade2.log'
fi
echo "oks=$oks fails=$fails"
EOS
docker run -d --name $name --label titer-test ${TITER_RUN_LABEL:+--label "$TITER_RUN_LABEL"} --privileged --cgroupns=private --network none --memory 1g --memory-swap 1g \
    --pids-limit 1024 --tmpfs /run --tmpfs /run/lock --tmpfs /tmp -e container=docker \
    -v "$ROOT/packaging/container-init/systemd-masks:/etc/systemd/system.control:ro" -v "$T":/t:ro \
    --entrypoint /lib/systemd/systemd "$IMG" > /dev/null || { echo "FAIL: the container with systemd did not start"; exit 1; }
i=0
until st=$(docker exec $name systemctl is-system-running 2> /dev/null); [ "$st" = running ] || [ "$st" = degraded ]; do
    i=$((i + 1)); [ $i -lt 300 ] || { echo "FAIL: systemd not up ($st)"; exit 1; }; sleep 0.1
done
out=$(docker exec $name sh /t/run.sh $kind "${LOWPORT_MUTANT:-0}" 2>&1)
printf '%s\n' "$out"
printf '%s\n' "$out" | grep -qx 'oks=[0-9]* fails=0' || { echo "test-lowport-upgrade: failed"; exit 1; }
echo "test-lowport-upgrade: all passed"
