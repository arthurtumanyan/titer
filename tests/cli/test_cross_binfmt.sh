#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
# packaging/cross-build.sh finds the qemu-user binfmt entry of each architecture (CROSS_BINFMT_CHECK=1,
# BINFMT_DIR a stand-in for /proc/sys/fs/binfmt_misc): qemu-NAME or a variant qemu-NAME-SUFFIX such as
# qemu-aarch64-F, only when enabled; qemu-mipsel is not the entry of mips, qemu-armeb not that of armv7.
# Exit 77 (skipped) without docker (the script requires it first).
# proves: F-CROSS
command -v docker > /dev/null 2>&1 || exit 77
top=$(cd "$(dirname "$0")/../.." && pwd)
tmp=$(mktemp -d) || exit 1
trap 'rm -rf "$tmp"' EXIT
fail=0
entry() { printf '%s\ninterpreter /usr/bin/qemu-x\n' "$2" > "$tmp/$1"; }
run() { BINFMT_DIR=$tmp CROSS_BINFMT_CHECK=1 "$top/packaging/cross-build.sh" "$@" 2> "$tmp/stderr"; }   # stdout: the entry
check() {   # ARCH WANT(entry name or 77) WHAT
    out=$(run "$1"); rc=$?
    if [ "$2" = 77 ]; then
        [ $rc = 77 ] && echo "ok   $1: no entry ($3)" || { echo "FAIL $1: rc $rc, $out ($3)"; fail=1; }
    else
        [ $rc = 0 ] && [ "$out" = "cross $1: binfmt $2" ] && echo "ok   $1: $2 ($3)" || { echo "FAIL $1: rc $rc, $out ($3)"; fail=1; }
    fi
}
entry qemu-aarch64-F enabled
entry qemu-armeb enabled
entry qemu-mipsel enabled
check aarch64 qemu-aarch64-F "a variant with a suffix"
check armv7 77 "qemu-armeb is not qemu-arm"
check mipsel qemu-mipsel "the plain name"
check mips 77 "qemu-mipsel is not qemu-mips"
entry qemu-arm disabled
check armv7 77 "a disabled entry"
entry qemu-arm enabled
check armv7 qemu-arm "the plain name, enabled"
out=$(run x86_64); [ "$out" = "cross x86_64: native" ] && echo "ok   x86_64: native" || { echo "FAIL x86_64: $out"; fail=1; }
echo "test_cross_binfmt: $([ $fail = 0 ] && echo 'all passed' || echo failed)"
exit $fail
