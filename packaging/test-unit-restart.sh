#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
# The package upgrade of the deb restarts a running unit when the unit files differ from those it was started from,
# and replaces the binary in place otherwise (debian/titer.postinst titer_update): systemd applies a unit's sandbox
# only at a start. The deb of DIR (titer_*.deb, built for Debian 13) is installed in a container of
# titer-unitrestart:debian-13 (debian:13 with systemd and the package's dependencies, built once) that boots systemd; titer.service and the
# instance titer@second.service run; then packages made from it by dpkg-deb with a higher version are installed:
#   +u1, the same units: the binary upgrade (the same InvocationID, a new main process);
#   +u2, Environment=TITER_UNIT_GEN=2 added to both units: a restart (a new InvocationID, the variable in the
#        environment of the new main process, which only a start from the new unit gives it);
#   +u2 again: the binary upgrade; once more with the record of the start removed: a restart;
#   +u3, the units changed again, titer.conf refused by the binary: no restart, the running titer kept.
#   packaging/test-unit-restart.sh DIR      (exit 77 without docker or when the image could not be built)
# proves: F-PKG-UNITRESTART
set -u
ROOT=$(cd "$(dirname "$0")/.." && pwd)
DIR=$(realpath "${1:-}" 2> /dev/null) && ls "$DIR"/titer_*.deb > /dev/null 2>&1 || { echo "usage: $0 DIR (with titer_*.deb)"; exit 2; }
# the RPM scriptlet (packaging/titer.spec %postun) runs the same functions, not run here: held to the deb's text
# (titer_check is in the spec twice, in %posttrans and in %postun: each copy held to the deb's)
for fn in titer_unit_changed titer_check titer_restart titer_update; do
    a=$(sed -n "/^$fn() {/,/^}/p" "$ROOT/debian/titer.postinst"); n=$(grep -c "^$fn() {" "$ROOT/packaging/titer.spec")
    b=$(sed -n "/^$fn() {/,/^}/p" "$ROOT/packaging/titer.spec"); c=$a; i=1; while [ $i -lt "$n" ]; do c=$(printf '%s\n%s' "$c" "$a"); i=$((i + 1)); done
    if [ -n "$a" ] && [ "$n" -ge 1 ] && [ "$c" = "$b" ]; then echo "ok   $fn: the same in debian/titer.postinst and packaging/titer.spec ($n)"
    else echo "FAIL $fn differs between debian/titer.postinst and packaging/titer.spec"; exit 1; fi
done
command -v docker > /dev/null 2>&1 && docker info > /dev/null 2>&1 || exit 77
IMG=titer-unitrestart:debian-13
if ! docker image inspect $IMG > /dev/null 2>&1; then
    printf 'FROM debian:13\nRUN %s\n' 'apt-get update -q && apt-get install -y -q --no-install-recommends systemd adduser procps && rm -rf /var/lib/apt/lists/*' |
        docker build -q --memory 1g -t $IMG - > /dev/null 2>&1 || { echo "skip: the image $IMG could not be built"; exit 77; }
fi
T=$(mktemp -d)
name=titer-unitrestart-$$
trap 'docker rm -f $name > /dev/null 2>&1; rm -rf "$T"' EXIT
cp "$(ls "$DIR"/titer_*.deb | head -1)" "$T/titer.deb"
cat > "$T/run.sh" << 'EOS'
set -u
fails=0
check() { d=$1; shift; if "$@" > /dev/null 2>&1; then echo "ok   $d"; else echo "FAIL $d"; fails=$((fails + 1)); fi; }
wait_for() { n=$1; shift; i=0; until "$@" > /dev/null 2>&1; do i=$((i + 1)); [ $i -lt "$n" ] || return 1; sleep 0.1; done; }
prop() { systemctl show -p "$2" --value "$1"; }
U="titer.service titer@second.service"
rm -f /usr/sbin/policy-rc.d
# the variants: version VER, a line added to the units (or none)
mkpkg() {
    rm -rf /tmp/pkg && dpkg-deb -R /t/titer.deb /tmp/pkg
    sed -i "s/^Version: .*/&$1/" /tmp/pkg/DEBIAN/control
    [ -z "$2" ] || sed -i "s/^Type=notify\$/&\n$2/" /tmp/pkg/usr/lib/systemd/system/titer.service \
        /tmp/pkg/usr/lib/systemd/system/titer@.service
    dpkg-deb -b /tmp/pkg "/tmp/titer$1.deb" > /dev/null
}
mkpkg +u1 ""; mkpkg +u2 "Environment=TITER_UNIT_GEN=2"; mkpkg +u3 "Environment=TITER_UNIT_GEN=3"
DEBIAN_FRONTEND=noninteractive dpkg -i /t/titer.deb > /tmp/i0.log 2>&1 || { cat /tmp/i0.log; exit 1; }
cat > /etc/titer/second.conf << 'EOC'
listen 127.0.0.1:3911 proxy name=second
rules rules.conf
pid_file /run/titer-second/titer.pid
admin_socket /run/titer-second/titer.sock
EOC
check "titer.service and titer@second.service start" systemctl start $U
active() { for u in $U; do systemctl is-active -q $u || return 1; done; }
check "both active" wait_for 100 active
snap() { for u in $U; do echo "$u $(prop $u InvocationID) $(prop $u MainPID)"; done > /tmp/snap; }
# $1 same|new: the InvocationID of each unit against the snapshot; the main process is new in both cases
cmp_snap() {
    while read u inv pid; do
        now=$(prop $u InvocationID); p=$(prop $u MainPID)
        [ -n "$p" ] && [ "$p" != 0 ] && [ "$p" != "$pid" ] || return 1
        if [ "$1" = same ]; then [ "$now" = "$inv" ] || return 1; else [ "$now" != "$inv" ] || return 1; fi
    done < /tmp/snap
}
envgen() { for u in $U; do tr '\0' '\n' < /proc/$(prop $u MainPID)/environ | grep -qx "TITER_UNIT_GEN=$1" || return 1; done; }
inst() { DEBIAN_FRONTEND=noninteractive dpkg -i "$1" > /tmp/out.log 2>&1; r=$?; sed 's/^/    | /' /tmp/out.log; return $r; }
check "a record of the unit files per unit" sh -c 'test -s /run/titer-unit/titer.service && test -s /run/titer-unit/titer@second.service'

snap; inst /tmp/titer+u1.deb
check "+u1 (units unchanged): binary upgrade, the same invocation, a new main process" wait_for 100 cmp_snap same
check "+u1: nothing restarted" sh -c '! grep -q restarted /tmp/out.log'

snap; inst /tmp/titer+u2.deb
check "+u2 (units changed): both units restarted, a new invocation" wait_for 100 cmp_snap new
check "+u2: the new main processes carry the unit's new Environment=" envgen 2
check "+u2: the restart is printed" grep -q 'titer.service was started from other unit files.*restarted' /tmp/out.log
check "+u2: both active" active

snap; inst /tmp/titer+u2.deb
check "+u2 again (units as at the start): binary upgrade, the same invocation" wait_for 100 cmp_snap same

rm -f /run/titer-unit/titer.service
snap; inst /tmp/titer+u2.deb
check "no record (a start by a version before it): titer.service restarted" sh -c \
    "test \"\$(systemctl show -p InvocationID --value titer.service)\" != \"$(sed -n 's/^titer.service \([^ ]*\) .*/\1/p' /tmp/snap)\""

cp /etc/titer/titer.conf /tmp/titer.conf.ok && echo "bogus_directive 1" >> /etc/titer/titer.conf
snap; inst /tmp/titer+u3.deb
check "+u3 with a refused titer.conf: titer.service not restarted, its process kept" sh -c \
    "test \"\$(systemctl show -p InvocationID --value titer.service) \$(systemctl show -p MainPID --value titer.service)\" = \"$(sed -n 's/^titer.service \([^ ]*\) \([0-9]*\)$/\1 \2/p' /tmp/snap)\""
check "+u3: the refusal and the way on are printed" sh -c "grep -q 'refuses its configuration' /tmp/out.log && grep -q 'systemctl restart titer.service' /tmp/out.log"
check "+u3: titer.service still active" systemctl is-active -q titer.service
check "+u3: the instance (its own configuration valid) restarted with the new unit" sh -c 'tr "\0" "\n" < /proc/$(systemctl show -p MainPID --value titer@second.service)/environ | grep -qx TITER_UNIT_GEN=3'
echo "fails=$fails"
EOS
docker run -d --name $name --label titer-test ${TITER_RUN_LABEL:+--label "$TITER_RUN_LABEL"} --privileged --cgroupns=private --network none --memory 1g --memory-swap 1g \
    --pids-limit 1024 --tmpfs /run --tmpfs /run/lock --tmpfs /tmp -e container=docker \
    -v "$ROOT/packaging/container-init/systemd-masks:/etc/systemd/system.control:ro" -v "$T":/t:ro \
    --entrypoint /lib/systemd/systemd $IMG > /dev/null || { echo "FAIL: the container with systemd did not start"; exit 1; }
i=0
until st=$(docker exec $name systemctl is-system-running 2> /dev/null); [ "$st" = running ] || [ "$st" = degraded ]; do
    i=$((i + 1)); [ $i -lt 300 ] || { echo "FAIL: systemd not up ($st)"; exit 1; }; sleep 0.1
done
out=$(docker exec $name sh /t/run.sh 2>&1)
printf '%s\n' "$out"
printf '%s\n' "$out" | grep -qx 'fails=0' || { echo "test-unit-restart: failed"; exit 1; }
echo "test-unit-restart: all passed"
