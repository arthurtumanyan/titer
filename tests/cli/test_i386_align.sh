#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
# The event tags of src/proxy.c on a 32-bit x86 target (OpenWrt i386/i686, FreeBSD i386): every tagged object is
# 8-aligned also where uint64_t and sockaddr_storage are 4-aligned inside a struct, so the static assertion of
# proxy.c holds. A syntax-only compile for i386 of the system's own kind (clang --target=i386-linux-gnu on Linux,
# i386-unknown-freebsd on FreeBSD, i386-unknown-openbsd on OpenBSD, else gcc -m32) with the default features; exit 77
# without a compiler that targets i386 with the system's headers. The headers must be of i386 themselves: the C
# library of a system without them (musl of Alpine x86_64) gives size_t as unsigned long beside the compiler's own
# unsigned int, and int64_t as a long of 4 bytes under gcc -m32: a system unfit for the check, not a fault of proxy.c.
#   tests/cli/test_i386_align.sh
cd "$(dirname "$0")/../.." || exit 1
case $(uname -s) in
    FreeBSD) target=i386-unknown-freebsd ;;
    OpenBSD) target=i386-unknown-openbsd ;;
    *)       target=i386-linux-gnu ;;
esac
# the system's headers for i386: the types of the C library and of the compiler agree, long is 4 bytes and the
# 64-bit integers of the C library are 8
probe='#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>
#include <sys/socket.h>
_Static_assert(sizeof(long) == 4 && sizeof(size_t) == 4 && sizeof(int64_t) == 8 && sizeof(int_fast64_t) == 8, "i386");'
cc=
if command -v clang > /dev/null 2>&1 && printf '%s\n' "$probe" | clang --target=$target -x c -fsyntax-only - 2> /dev/null; then
    cc="clang --target=$target"
elif printf '%s\n' "$probe" | gcc -m32 -x c -fsyntax-only - 2> /dev/null; then
    cc="gcc -m32"
fi
[ -n "$cc" ] || { echo "skipped: no compiler for i386 (clang or gcc -m32) with C library headers of i386"; exit 77; }
out=$($cc -std=c11 -D_GNU_SOURCE -Isrc -fsyntax-only -w src/proxy.c 2>&1)
if [ $? = 0 ]; then
    echo "ok   src/proxy.c compiles for i386 ($cc): the tagged objects are 8-aligned"
    echo "1 passed, 0 failed"
else
    echo "FAIL src/proxy.c does not compile for i386 ($cc)"
    echo "$out" | grep -m 5 error
    echo "0 passed, 1 failed"
    exit 1
fi
