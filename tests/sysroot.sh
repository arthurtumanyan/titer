#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
# A root directory for chroot inside an unprivileged user and mount namespace, in which every directory down to the
# test's own belongs to the namespace's root: root's titer system apply trusts titer.conf only when each directory
# on its way is root's and not writable by others, while in such a namespace / and the directories
# above a test directory belong to an unmapped uid. ROOT becomes a tmpfs (mode 0755) with /usr, /etc, /bin, /sbin,
# the library directories, /dev, /proc and /sys of the system bound in (a top-level link copied as a link), and
# each DIR bound at its own path below directories of the tmpfs (a DIR below one of the bound
# system directories is refused). It runs as the namespace's root, in a private mount namespace.
#   tests/sysroot.sh ROOT DIR...
set -eu
R=$1; shift
sys="usr etc bin sbin lib lib32 lib64 libx32 dev proc sys"
mount -t tmpfs -o mode=755,size=4m none "$R"
for d in $sys; do
    if [ -L "/$d" ]; then ln -s "$(readlink "/$d")" "$R/$d"
    elif [ -d "/$d" ]; then mkdir "$R/$d"; mount --rbind "/$d" "$R/$d"; fi
done
for dir in "$@"; do
    top=${dir#/}; top=${top%%/*}
    case " $sys " in *" $top "*) echo "sysroot.sh: $dir lies below the bound /$top" >&2; exit 1;; esac
    (umask 022; mkdir -p "$R$dir")
    mount --rbind "$dir" "$R$dir"
done
