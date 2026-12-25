#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
# The build's identity beside TITER_VERSION (src/build.c, the Makefile's BUILD_COMMIT and BUILD_PACKAGE): the values
# given, else those of .titer-build in a tree without git (as the packaging writes it), else the work tree's commit;
# characters outside letters, digits and . _ + - left out (a value reaches the compiler's command line and the JSON
# and metrics written without escaping); build.o made again when the values change; nothing when nothing is known; the
# release revision read from V-N, V-rN, VpN and V_N (FreeBSD) alike, V the tree's TITER_VERSION, any other package
# version shown as it is.
top=$(cd "$(dirname "$0")/../.." && pwd)
tmp=$(mktemp -d) || exit 1
trap 'rm -rf "$tmp"' EXIT
# the tree's version, the start of every package version whose revision is read (2.0.0 below is another one)
V=$(sed -n 's/.*TITER_VERSION "\(.*\)"/\1/p' "$top/src/titer.h")
[ -n "$V" ] && [ "$V" != 2.0.0 ] || { echo "FAIL: no TITER_VERSION of src/titer.h, or 2.0.0"; exit 1; }
pass=0 fail=0
check() { if [ "$2" = "$3" ]; then pass=$((pass + 1)); echo "ok   $1"; else fail=$((fail + 1)); echo "FAIL $1: [$2] wanted [$3]"; fi; }
printf '#include <stdio.h>\n#include "titer.h"\nint main(void) { printf("%%s|%%s|%%d|%%s\\n", titer_build_commit, titer_build_package, titer_build_revision(), titer_build_note()); return 0; }\n' \
    > "$tmp/p.c"
# id DIR OBJDIR [VAR=VALUE...]: build DIR's build.o into OBJDIR and print what it holds
id() {
    d=$1 o=$2; shift 2
    make -s -C "$d" OBJDIR="$o" "$@" "$o/build.o" > "$tmp/make.log" 2>&1 || { cat "$tmp/make.log"; echo "make failed"; return; }
    # linked with the flags build.o was made with (the sanitizer builds of make asan pass theirs down)
    ${CC:-cc} ${CFLAGS:-} -I"$top/src" -o "$tmp/p" "$tmp/p.c" "$d/$o/build.o" && "$tmp/p"
}
check "the values given" "$(id "$top" build/test-buildid TITER_BUILD_COMMIT=abc12345 TITER_BUILD_PACKAGE=${V}p9)" \
    "abc12345|${V}p9|9|$V-9, commit abc12345"
check "other values: build.o made again" "$(id "$top" build/test-buildid TITER_BUILD_COMMIT=def67890 TITER_BUILD_PACKAGE=$V-54)" \
    "def67890|$V-54|54|$V-54, commit def67890"
check "quotes, spaces, ; and \` left out" \
    "$(id "$top" build/test-buildid "TITER_BUILD_COMMIT=a'b;c d\"e\`x\`" "TITER_BUILD_PACKAGE=${V}p1 ; rm")" \
    "abcdex|${V}p1rm|0|${V}p1rm, commit abcdex"
c=$(git -C "$top" rev-parse --short=8 HEAD 2> /dev/null)
if [ -n "$c" ]; then
    git -C "$top" diff --quiet HEAD -- || c=$c-dirty
    check "a work tree: its commit" "$(id "$top" build/test-buildid)" "$c||0|commit $c"
fi
# a tree without git (a snapshot, the OpenBSD build's copy): the file, else nothing
mkdir -p "$tmp/t" && cp -R "$top/Makefile" "$top/src" "$tmp/t/" || exit 1
check "a tree without git or .titer-build: nothing" "$(id "$tmp/t" build/b)" "||0|"
printf '0123abcd\n%sp4\n' "$V" > "$tmp/t/.titer-build"
check "a tree without git: .titer-build" "$(id "$tmp/t" build/b)" "0123abcd|${V}p4|4|$V-4, commit 0123abcd"
printf '\n%s-7\n' "$V" > "$tmp/t/.titer-build"
check "the package alone" "$(id "$tmp/t" build/b)" "|$V-7|7|$V-7"
# the release revision, the same text from every system's package version; any other form kept as the package
for pv in "$V-r3|3|$V-3, commit c1" "$V-55|55|$V-55, commit c1" "${V}p56|56|$V-56, commit c1" \
          "${V}_57|57|$V-57, commit c1" "${V}_|0|${V}_, commit c1" \
          "2.0.0-5|0|2.0.0-5, commit c1" "$V-55.1|0|$V-55.1, commit c1" \
          "${V}p12345|0|${V}p12345, commit c1" "$V-0|0|$V-0, commit c1" "${V}p|0|${V}p, commit c1"; do
    # the bar quoted: an unquoted | in a ${...} pattern is an alternation in OpenBSD's ksh
    v=${pv%%"|"*}
    check "revision of $v" "$(id "$top" build/test-buildid TITER_BUILD_COMMIT=c1 TITER_BUILD_PACKAGE="$v")" "c1|$v|${pv#*"|"}"
done
rm -rf "$top/build/test-buildid"
echo "tests/cli/test_build_id.sh: $pass/$((pass + fail)) checks passed"
[ "$fail" = 0 ]
