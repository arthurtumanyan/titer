#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
# The build's identity beside TITER_VERSION (src/build.c, the Makefile's BUILD_COMMIT and BUILD_PACKAGE): the values
# given, else those of .titer-build in a tree without git (as the packaging writes it), else the work tree's commit;
# characters outside letters, digits and . _ + - left out (a value reaches the compiler's command line and the JSON
# and metrics written without escaping); build.o made again when the values change; nothing when nothing is known; the
# release revision read from 1.0.0-N, 1.0.0-rN, 1.0.0pN and 1.0.0_N (FreeBSD) alike, any other package version shown as it is.
top=$(cd "$(dirname "$0")/../.." && pwd)
tmp=$(mktemp -d) || exit 1
trap 'rm -rf "$tmp"' EXIT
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
check "the values given" "$(id "$top" build/test-buildid TITER_BUILD_COMMIT=abc12345 TITER_BUILD_PACKAGE=1.0.0p9)" \
    "abc12345|1.0.0p9|9|1.0.0-9, commit abc12345"
check "other values: build.o made again" "$(id "$top" build/test-buildid TITER_BUILD_COMMIT=def67890 TITER_BUILD_PACKAGE=1.0.0-54)" \
    "def67890|1.0.0-54|54|1.0.0-54, commit def67890"
check "quotes, spaces, ; and \` left out" \
    "$(id "$top" build/test-buildid "TITER_BUILD_COMMIT=a'b;c d\"e\`x\`" "TITER_BUILD_PACKAGE=1.0.0p1 ; rm")" \
    "abcdex|1.0.0p1rm|0|1.0.0p1rm, commit abcdex"
c=$(git -C "$top" rev-parse --short=8 HEAD 2> /dev/null)
if [ -n "$c" ]; then
    git -C "$top" diff --quiet HEAD -- || c=$c-dirty
    check "a work tree: its commit" "$(id "$top" build/test-buildid)" "$c||0|commit $c"
fi
# a tree without git (a snapshot, the OpenBSD build's copy): the file, else nothing
mkdir -p "$tmp/t" && cp -R "$top/Makefile" "$top/src" "$tmp/t/" || exit 1
check "a tree without git or .titer-build: nothing" "$(id "$tmp/t" build/b)" "||0|"
printf '0123abcd\n1.0.0p4\n' > "$tmp/t/.titer-build"
check "a tree without git: .titer-build" "$(id "$tmp/t" build/b)" "0123abcd|1.0.0p4|4|1.0.0-4, commit 0123abcd"
printf '\n1.0.0-7\n' > "$tmp/t/.titer-build"
check "the package alone" "$(id "$tmp/t" build/b)" "|1.0.0-7|7|1.0.0-7"
# the release revision, the same text from every system's package version; any other form kept as the package
for pv in "1.0.0-r3|3|1.0.0-3, commit c1" "1.0.0-55|55|1.0.0-55, commit c1" "1.0.0p56|56|1.0.0-56, commit c1" \
          "1.0.0_57|57|1.0.0-57, commit c1" "1.0.0_|0|1.0.0_, commit c1" \
          "2.0.0-5|0|2.0.0-5, commit c1" "1.0.0-55.1|0|1.0.0-55.1, commit c1" \
          "1.0.0p12345|0|1.0.0p12345, commit c1" "1.0.0-0|0|1.0.0-0, commit c1" "1.0.0p|0|1.0.0p, commit c1"; do
    # the bar quoted: an unquoted | in a ${...} pattern is an alternation in OpenBSD's ksh
    v=${pv%%"|"*}
    check "revision of $v" "$(id "$top" build/test-buildid TITER_BUILD_COMMIT=c1 TITER_BUILD_PACKAGE="$v")" "c1|$v|${pv#*"|"}"
done
rm -rf "$top/build/test-buildid"
echo "tests/cli/test_build_id.sh: $pass/$((pass + fail)) checks passed"
[ "$fail" = 0 ]
