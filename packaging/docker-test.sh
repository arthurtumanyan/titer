#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
# Builds the native package of each image in a clean container, then installs it in a second container
# of the same image that runs systemd (Alpine: busybox init with OpenRC) as its init, and checks it there
# (packaging/test-installed.sh, packaging/test-installed-openrc.sh): the user, the files, the service
# start, a request through the proxy, titerctl, reload, an upgrade by SIGUSR2, removal and purge. Then the system
# changes of firewall yes and their removal with the package (packaging/test-journal.sh, JOURNAL=0 leaves it out),
# in a container of its own. For the apks, a start that fails after titer system apply (packaging/test-start-failure.sh,
# STARTFAIL=0 leaves it out). For the debs of Debian 13, the upgrade of a running unit after a change of the unit files
# (packaging/test-unit-restart.sh, UNITRESTART=0 leaves it out).
# INSTALL=0 leaves out the install test.
# Then titer and
# titer-monitoring in a third container with Prometheus and Grafana of the distribution
# (packaging/test-installed-monitoring.sh: enable, the scrape of titer, the dashboard, disable, removal).
#
# usage: [CHECK=0] [PLATFORM=linux/arm64] packaging/docker-test.sh [IMAGE ...]
#   default: fedora:latest ubuntu:24.04 ubuntu:26.04 debian:12 debian:13 alpine:latest
#   CHECK=0 skips "make test" during the package build, LINT=0 rpmlint and lintian, JOBS=N builds the deb with N
#   parallel jobs (packaging/container-build.sh). PLATFORM runs the images of another architecture (docker
#   --platform; through qemu-user binfmt entries registered on the host with the F flag, docs/DEVELOPER.md
#   "Packages for arm64"); the results then go to build/containers/TAG-ARCH/, and the build's tests are told that
#   the processor is emulated (TITER_TEST_EMULATED=1). MONITORING=0 leaves out the test of
#   titer-monitoring (it downloads Prometheus and Grafana, on Debian and Ubuntu from Grafana's APT repository). REUSE=1 tests the packages a
#   previous run left in build/containers/TAG/ instead of building them again (a build of their own otherwise).
# An image named alpine* or NAMESPACE/alpine* (arm64v8/alpine:latest) is tested under OpenRC, every other under systemd.
# The containers run --privileged (systemd needs to mount and to manage cgroups). Packages and
# per-image results go to build/containers/TAG/.
set -u
ROOT=$(cd "$(dirname "$0")/.." && pwd)
OUT=$ROOT/build/containers
mkdir -p "$OUT"
[ $# -gt 0 ] || set -- fedora:latest ubuntu:24.04 ubuntu:26.04 debian:12 debian:13 alpine:latest

# starts container $2 of image $1 with its init (Alpine: busybox init with OpenRC; others: systemd) and waits
# for it; sets test to the install test of that init
start() {
    case $1 in
        alpine*|*/alpine*)
            echo "=== $1: container under OpenRC"
            # busybox init runs OpenRC (rc_sys docker), with syslog in the boot runlevel as on an installed Alpine;
            # its inittab without the gettys, which would take the host's terminals (packaging/container-init/README)
            prep='apk add -q openrc busybox-openrc logrotate curl procps-ng > /dev/null && sed -i "s/^#rc_sys=\"\"/rc_sys=\"docker\"/" /etc/rc.conf && rc-update -q add syslog boot && exec /sbin/init'
            docker run -d ${PLATFORM:+--platform "$PLATFORM"} --name "$2" --privileged --memory=4g --memory-swap=4g --pids-limit=2048 --tmpfs /run:size=256m --tmpfs /tmp:size=512m \
                -v "$ROOT/packaging/container-init/alpine-inittab:/etc/inittab:ro" -v "$ROOT":/src:ro -v "$dir":/out "$1" sh -c "$prep" > /dev/null
            # OpenRC has reached the default runlevel (bounded: 300 s)
            i=0
            until docker exec "$2" sh -c 'test -e /run/openrc/softlevel && rc-service syslog status' > /dev/null 2>&1; do
                i=$((i + 1)); [ $i -lt 300 ] || break; sleep 1
            done
            test=test-installed-openrc.sh ;;
        *)
            echo "=== $1: container under systemd"
            # systemd-binfmt is masked: in a privileged container /proc/sys/fs/binfmt_misc is the host's, and at boot it
            # would unregister the host's entries (qemu-user for make cross and the arm64 images) for the image's own;
            # it and the other units that would act on the host are masked (packaging/container-init/README)
            nobinfmt='ln -sf /dev/null /etc/systemd/system/systemd-binfmt.service'
            case $1 in
                # --allowerasing: RHEL 9 and its rebuilds ship curl-minimal, which conflicts with curl; diffutils: cmp,
                # which the RHEL rebuilds' images lack
                fedora*|*centos*|*rocky*|*alma*) prep="dnf -y -q install --allowerasing systemd procps-ng curl diffutils > /dev/null && $nobinfmt && exec /usr/lib/systemd/systemd" ;;
                *) prep="apt-get -qq update && DEBIAN_FRONTEND=noninteractive apt-get -qq -y install systemd systemd-sysv curl > /dev/null && $nobinfmt && exec /lib/systemd/systemd" ;;
            esac
            docker run -d ${PLATFORM:+--platform "$PLATFORM"} --name "$2" --privileged --cgroupns=private --memory=4g --memory-swap=4g --pids-limit=2048 --tmpfs /run:size=256m --tmpfs /run/lock:size=16m --tmpfs /tmp:size=512m \
                -e container=docker -v "$ROOT/packaging/container-init/systemd-masks:/etc/systemd/system.control:ro" -v "$ROOT":/src:ro -v "$dir":/out "$1" sh -c "$prep" > /dev/null
            # systemd is PID 1 once the packages are installed (bounded: 300 s)
            i=0
            until docker exec "$2" sh -c 'test "$(cat /proc/1/comm)" = systemd && systemctl is-system-running --wait > /dev/null 2>&1; s=$(systemctl is-system-running); test "$s" = running -o "$s" = degraded' 2> /dev/null; do
                i=$((i + 1)); [ $i -lt 300 ] || break; sleep 1
            done
            test=test-installed.sh ;;
    esac
}

status=0
summary=
# the host's binfmt entries (qemu-user): no test container may remove them (see nobinfmt below)
binfmt() { ls /proc/sys/fs/binfmt_misc 2> /dev/null | grep -v -x -e register -e status | sort; }
binfmt > "$OUT/binfmt-before"
for image in "$@"; do
    tag=$(printf '%s' "$image" | tr ':/' '--')${PLATFORM:+-${PLATFORM##*/}}
    dir=$OUT/$tag
    if [ "${REUSE:-0}" = 1 ] && ls "$dir"/titer[_-]*[0-9]*.* > /dev/null 2>&1 && grep -q '^container-build: done' "$dir/build.log" 2> /dev/null; then
        echo "=== $image: packages of the previous build (REUSE=1)"
        rm -f "$dir/install.log"
    elif ! { rm -rf "$dir" && mkdir -p "$dir"; }; then
        echo "FAIL $image: build/containers/$tag could not be emptied"
        summary="$summary
FAIL $image: build/containers/$tag could not be emptied"
        status=1
        continue
    elif echo "=== $image: build" && ! docker run --rm ${PLATFORM:+--platform "$PLATFORM" -e TITER_TEST_EMULATED=1} -e JOBS="${JOBS:-}" --memory=6g --memory-swap=6g --pids-limit=4096 -e CHECK="${CHECK:-1}" -e LINT="${LINT:-1}" -e HOST_UID="$(id -u)" -e HOST_GID="$(id -g)" \
            -v "$ROOT":/src:ro -v "$dir":/out "$image" sh /src/packaging/container-build.sh > "$dir/build.log" 2>&1; then
        tail -30 "$dir/build.log"
        echo "FAIL $image: package build (build/containers/$tag/build.log)"
        summary="$summary
FAIL $image: package build"
        status=1
        continue
    fi
    # the example sets the installed package is held to (packaging/test-installed.sh, test-installed-openrc.sh)
    make -s --no-print-directory -C "$ROOT" list-examples FEATURES=full > "$dir/examples-full.txt"
    name=titer-pkgtest-$tag-$$
    : > "$dir/install.log"
    if [ "${INSTALL:-1}" = 1 ]; then
    start "$image" "$name"
    rm -f "$dir"/installed-*.bin
    docker exec "$name" sh /src/packaging/$test 2>&1 | tee "$dir/install.log"
    docker rm -f "$name" > /dev/null
    # the binaries the packages installed (copied out by the test) are stripped
    "$ROOT"/packaging/check-stripped.sh "titer (installed)":"$dir/installed-titer.bin" | tee -a "$dir/install.log"
    fi
    # the upgrade of a running unit: a restart when the unit files changed, the binary upgrade otherwise
    # (packaging/test-unit-restart.sh, its own container; the debs of Debian 13 only; UNITRESTART=0: not)
    if [ "${UNITRESTART:-1}" = 1 ] && [ "$tag" = debian-13 ]; then
        echo "=== $image: upgrade of a running unit"
        "$ROOT"/packaging/test-unit-restart.sh "$dir" 2>&1 | tee -a "$dir/install.log"
    fi
    # the system changes and their removal with the package, in a container of its own (JOURNAL=0: not)
    if [ "${JOURNAL:-1}" = 1 ]; then
        echo "=== $image: system changes and removal"
        start "$image" "$name-jrn"
        docker exec "$name-jrn" sh /src/packaging/test-journal.sh 2>&1 | tee -a "$dir/install.log"
        docker rm -f "$name-jrn" > /dev/null
    fi
    # a start that fails after titer system apply leaves the machine as before, under OpenRC (the apks; STARTFAIL=0:
    # not; packaging/test-start-failure.sh, its own container)
    if [ "${STARTFAIL:-1}" = 1 ] && ls "$dir"/titer-[0-9]*-r0.apk > /dev/null 2>&1; then
        echo "=== $image: a failed start"
        start "$image" "$name-sf"
        docker exec "$name-sf" sh /src/packaging/test-start-failure.sh 2>&1 | tee -a "$dir/install.log"
        docker rm -f "$name-sf" > /dev/null
    fi
    # titer-monitoring in a container of its own: Prometheus and Grafana of the distribution (MONITORING=0: not)
    if [ "${MONITORING:-1}" = 1 ]; then
        echo "=== $image: titer-monitoring"
        start "$image" "$name-mon"
        docker exec "$name-mon" sh /src/packaging/test-installed-monitoring.sh 2>&1 | tee -a "$dir/install.log"
        docker rm -f "$name-mon" > /dev/null
    fi
    gone=$(binfmt | comm -13 - "$OUT/binfmt-before" | paste -sd' ' -)
    [ -z "$gone" ] || echo "FAIL the test container removed binfmt entries of the host: $gone" | tee -a "$dir/install.log"
    n_fail=$(grep -c '^FAIL' "$dir/install.log")
    n_ok=$(grep -c '^ok' "$dir/install.log")
    [ "$n_fail" -eq 0 ] && [ "$n_ok" -gt 0 ] || status=1
    summary="$summary
$image: $n_ok ok, $n_fail FAIL"
done
echo "=== summary$summary"
exit $status
