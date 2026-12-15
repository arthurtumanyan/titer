#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
# A start of the OpenWrt service that fails after titer system apply leaves the machine as before
# (packaging/test-start-failure.sh): the .ipk (24.10) or .apk (25.12 and later) of titer of make openwrt in an OpenWrt
# rootfs container of its release (the image openwrt/rootfs:x86-64-RELEASE) whose init is procd:
#   packaging/openwrt-start-failure.sh [RELEASE ...]      (default: 24.10.8 25.12.6)
# The packages come from build/openwrt/x86-64-RELEASE (packaging/openwrt-build.sh; OPENWRT_PKGS=DIR takes them from
# DIR/x86-64-RELEASE instead); INIT_SCRIPT=PATH (relative to the tree) puts that init script in place of the
# package's. The containers run --privileged (procd manages the network namespace of the container; nftables and the
# policy routing are those of the container's namespace). Output per release: build/openwrt/start-failure-RELEASE.log.
# proves: F-SYSCHANGE
set -u
cd "$(dirname "$0")/.."
ROOT=$PWD
[ $# -gt 0 ] || set -- 24.10.8 25.12.6
mkdir -p build/openwrt
failed=0
for r; do
    pkgs=${OPENWRT_PKGS:-$ROOT/build/openwrt}/x86-64-$r
    ls "$pkgs"/titer*.[ia]pk > /dev/null 2>&1 || { echo "openwrt-start-failure: no packages in $pkgs (packaging/openwrt-build.sh x86-64-$r)" >&2; exit 1; }
    log=build/openwrt/start-failure-$r.log
    image=openwrt/rootfs:x86-64-$r
    docker pull -q "$image" > /dev/null 2>&1 || true
    echo "=== $image $(docker image inspect --format '{{index .RepoDigests 0}}' "$image" 2> /dev/null)" > "$log"
    name=titer-owrt-startfail-$r-$$
    docker run -d --name "$name" --privileged --memory=1g --memory-swap=1g --pids-limit=1024 \
        -v "$ROOT/packaging/container-init/openwrt-inittab:/etc/inittab:ro" -v "$ROOT/packaging/container-init/noop:/sbin/udevtrigger:ro" \
        -v "$ROOT":/src:ro -v "$pkgs":/out:ro "$image" /sbin/init > /dev/null
    # procd has run every init script (bounded: 120 s)
    i=0
    until docker exec "$name" sh -c 'logread 2> /dev/null | grep -q "init complete"' > /dev/null 2>&1; do
        i=$((i + 1)); [ $i -lt 120 ] || break; sleep 1
    done
    docker exec ${INIT_SCRIPT:+-e INIT_SCRIPT=/src/$INIT_SCRIPT} "$name" sh /src/packaging/test-start-failure.sh titer >> "$log" 2>&1
    docker rm -f "$name" > /dev/null
    n_fail=$(grep -c '^FAIL' "$log")
    n_ok=$(grep -c '^ok' "$log")
    echo "openwrt-start-failure $r: $n_ok ok, $n_fail FAIL ($log)"
    [ "$n_fail" -eq 0 ] && [ "$n_ok" -gt 0 ] || failed=$((failed + 1))
done
exit $failed
