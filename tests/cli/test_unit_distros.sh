#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
# The shipped units (packaging/systemd) pass `systemd-analyze verify` without a message under the systemd of
# every supported distribution, the oldest among them included: Debian 12 and EL9 carry systemd 252, which
# knows no system call group @sandbox (added in systemd 254) and ignores it with "Unknown system call group",
# leaving Landlock's calls outside the unit's filter; a system call name that systemd or its libseccomp does
# not know is a message as well ("Failed to parse system call, ignoring"). One image per
# distribution with systemd installed (titer-unitcheck:NAME) is built once and reused; the units are checked
# in it without network. Exit 77 without docker, or when an image could not be built (named in the output).
# With --landlock TITER (a titer built against the C library of the distributions given, such as one built in
# the bookworm builder image), each image also boots systemd as PID 1 (--privileged, systemd-binfmt masked so
# that the host's binfmt entries stay), starts the shipped titer.service with that binary and requires
# "landlock: file system access restricted" in its journal and no "refuses Landlock's calls" (default
# distribution debian:12).
#   tests/cli/test_unit_distros.sh [--landlock TITER] [DISTRO...]     (default: all below)
# proves: F-SD-UNIT
set -u
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
command -v docker > /dev/null 2>&1 && docker info > /dev/null 2>&1 || exit 77
ALL="debian:12 debian:13 ubuntu:24.04 ubuntu:26.04 rockylinux:9 almalinux:9 almalinux:10 fedora:latest"
LL=
if [ "${1:-}" = --landlock ]; then
    LL=$(realpath "${2:-}" 2> /dev/null) && [ -f "$LL" ] && [ -x "$LL" ] || { echo "--landlock: no binary ${2:-}"; exit 2; }
    shift 2; ALL=debian:12
fi
DISTROS=${*:-$ALL}
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
cp "$ROOT/packaging/systemd/titer.service" "$ROOT/packaging/systemd/titer@.service" \
   "$ROOT/packaging/systemd/titer.socket" "$T/"
[ -z "$LL" ] || cp "$LL" "$T/titer.bin"
cat > "$T/run.sh" << 'EOS'
set -u
# stand-ins for the binaries the units start: verify only checks that they exist and are executable
for b in titer titerctl; do printf '#!/bin/sh\nexit 0\n' > /usr/sbin/$b; chmod 755 /usr/sbin/$b; done
d=$(mktemp -d)
cp /t/titer.service /t/titer@.service /t/titer.socket "$d/"
echo "systemd: $(systemd-analyze --version | head -1)"
echo "--- verify"
systemd-analyze verify --man=no "$d/titer.service" "$d/titer.socket" "$d/titer@test.service" 2>&1
echo "--- end"
EOS
cat > "$T/boot.sh" << 'EOS'
set -u
useradd -r -M -s /usr/sbin/nologin titer 2> /dev/null || useradd -r -M -s /sbin/nologin titer
install -m 755 /t/titer.bin /usr/sbin/titer && ln -sf titer /usr/sbin/titerctl
mkdir -p /etc/titer && printf 'listen 127.0.0.1:3910 proxy\n' > /etc/titer/titer.conf
cp /t/titer.service /etc/systemd/system/ && systemctl daemon-reload && systemctl start titer.service
echo "start rc=$?"
for i in $(seq 1 100); do journalctl -u titer -o cat --no-pager | grep -q 'landlock:' && break; sleep 0.1; done
journalctl -u titer -o cat --no-pager | grep 'landlock:'
EOS
fail=0 skip=0
for dist in $DISTROS; do
    img="titer-unitcheck:$(echo "$dist" | tr ':/' '--')"
    if ! docker image inspect "$img" > /dev/null 2>&1; then
        case $dist in
            debian:*|ubuntu:*) inst='apt-get update -q && apt-get install -y -q --no-install-recommends systemd && rm -rf /var/lib/apt/lists/*' ;;
            *) inst='dnf -y -q install systemd && dnf clean all' ;;
        esac
        printf 'FROM %s\nRUN %s\n' "$dist" "$inst" | docker build -q --memory 1g -t "$img" - > "$T/build.log" 2>&1 || {
            echo "skip $dist: the image $img could not be built ($(tail -1 "$T/build.log"))"; skip=1; continue; }
    fi
    out=$(docker run --rm --network none --memory 512m --label titer-test -v "$T":/t:ro "$img" sh /t/run.sh 2>&1)
    sdv=$(printf '%s\n' "$out" | sed -n 's/^systemd: //p')
    msgs=$(printf '%s\n' "$out" | sed -n '/^--- verify$/,/^--- end$/p' | grep -v '^--- ')
    if printf '%s\n' "$out" | grep -q '^--- end$' && [ -z "$msgs" ]; then
        echo "ok   $dist ($sdv): systemd-analyze verify prints nothing"
    else
        echo "FAIL $dist ($sdv): messages for the shipped units:"; printf '%s\n' "${msgs:-$out}" | sed 's/^/    /'
        fail=1
    fi
    [ -n "$LL" ] || continue
    name=titer-unitcheck-$$
    # systemd-binfmt masked: in a privileged container /proc/sys/fs/binfmt_misc is the host's
    docker run -d --rm --name $name --label titer-test --privileged --cgroupns=private --network none --memory 768m \
        --tmpfs /run --tmpfs /run/lock --tmpfs /tmp -v /dev/null:/etc/systemd/system/systemd-binfmt.service:ro \
        -v /dev/null:/etc/systemd/system/proc-sys-fs-binfmt_misc.automount:ro \
        -v /dev/null:/etc/systemd/system/proc-sys-fs-binfmt_misc.mount:ro -v "$T":/t:ro \
        --entrypoint sh "$img" -c 'exec $(ls /lib/systemd/systemd /usr/lib/systemd/systemd 2> /dev/null | head -1)' \
        > /dev/null || { echo "FAIL $dist: the container with systemd did not start"; fail=1; continue; }
    st=
    for i in $(seq 1 100); do
        st=$(docker exec $name systemctl is-system-running 2> /dev/null)
        case $st in running|degraded) break ;; esac; sleep 0.1
    done
    out=$(docker exec $name sh /t/boot.sh 2>&1)
    docker kill $name > /dev/null 2>&1
    if printf '%s\n' "$out" | grep -q 'landlock: file system access restricted' \
            && ! printf '%s\n' "$out" | grep -q "refuses Landlock's calls"; then
        echo "ok   $dist ($sdv): titer.service as shipped sets its Landlock rules"
    else
        echo "FAIL $dist ($sdv, system ${st:-not up}): titer.service without Landlock rules:"
        printf '%s\n' "$out" | sed 's/^/    /'; fail=1
    fi
done
if [ $fail = 1 ]; then echo "test_unit_distros: failed"; exit 1; fi
if [ $skip = 1 ]; then echo "test_unit_distros: skipped (an image was missing)"; exit 77; fi
echo "test_unit_distros: all passed"
