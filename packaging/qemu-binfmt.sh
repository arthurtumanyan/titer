#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
# Registers a qemu-user binfmt entry for aarch64 with the F flag (the interpreter opened once, at registration),
# so that containers of linux/arm64 images run on an x86_64 host (docker --platform linux/arm64;
# packaging/docker-test.sh with PLATFORM, docs/DEVELOPER.md "Packages for arm64"). The entries of the
# distribution's qemu-user-binfmt (flags PO, an interpreter path inside each container) do not reach into a
# container; this one is added beside them, named qemu-aarch64-F, and as the newer entry it is matched first.
# The interpreter is qemu-aarch64-static of Debian 13's package qemu-user-static, registered from a
# privileged debian:13 container (docker; writing to /proc/sys/fs/binfmt_misc/register needs root, which the container has).
# The entry lasts until the next boot (or: echo -1 > /proc/sys/fs/binfmt_misc/qemu-aarch64-F, as root).
#   packaging/qemu-binfmt.sh          register unless registered; then run an arm64 container as the check
set -eu
image=${QEMU_BINFMT_IMAGE:-debian:13}
if [ ! -e /proc/sys/fs/binfmt_misc/qemu-aarch64-F ]; then
    command -v docker > /dev/null || { echo "qemu-binfmt: docker is needed" >&2; exit 77; }
    docker run --rm --privileged --memory=1g "$image" sh -ec '
        export DEBIAN_FRONTEND=noninteractive
        apt-get -qq update && apt-get -qq -y install --no-install-recommends qemu-user-static > /dev/null
        q=/usr/bin/qemu-aarch64-static
        # static: nothing of this container is needed after the registration
        ldd "$q" 2>&1 | grep -q -e "statically linked" -e "not a dynamic" || { echo "qemu-binfmt: $q is not static" >&2; exit 1; }
        [ -e /proc/sys/fs/binfmt_misc/register ] || mount -t binfmt_misc binfmt_misc /proc/sys/fs/binfmt_misc
        magic="\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x02\x00\xb7\x00"
        mask="\xff\xff\xff\xff\xff\xff\xff\x00\xff\xff\xff\xff\xff\xff\xff\xff\xfe\xff\xff\xff"
        printf "%s" ":qemu-aarch64-F:M::$magic:$mask:$q:F" > /proc/sys/fs/binfmt_misc/register
        "$q" --version | head -1'
fi
sed -n 's/^flags: /qemu-aarch64-F flags: /p' /proc/sys/fs/binfmt_misc/qemu-aarch64-F
m=$(docker run --rm --platform linux/arm64 arm64v8/debian:13 uname -m)
[ "$m" = aarch64 ] || { echo "qemu-binfmt: an arm64 container reports '$m'" >&2; exit 1; }
echo "qemu-binfmt: arm64 containers run (uname -m: $m)"
