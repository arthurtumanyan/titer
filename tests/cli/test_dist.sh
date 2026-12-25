#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
# make dist packs the tracked files only: in a clone of the repository, a file that is
# neither tracked nor ignored (a key, a local configuration) is left out, a tracked one is in.
# With SOURCE_DATE_EPOCH the tarball is the same from a checkout with other file times and modes.
# Exit 77 (skipped) without git or outside a git checkout.
# proves: F-DIST-REPRO
command -v git >/dev/null 2>&1 || exit 77
top=$(git rev-parse --show-toplevel 2>/dev/null) || exit 77
tmp=$(mktemp -d) || exit 1
trap 'rm -rf "$tmp"' EXIT
git clone -q --no-hardlinks "$top" "$tmp/src" || exit 1
cp "$top/Makefile" "$tmp/src/Makefile"     # the Makefile as it is now
echo secret > "$tmp/src/tests/untracked-probe.key"
make -s -C "$tmp/src" dist VERSION=0-dist-test >/dev/null || exit 1
list=$(tar -tzf "$tmp/src/build/titer-0-dist-test.tar.gz") || exit 1
fail=0
if echo "$list" | grep -q 'untracked-probe.key'; then
    echo "FAIL make dist: an untracked file is packed"; fail=1
else
    echo "ok   make dist: an untracked file is left out"
fi
if echo "$list" | grep -q '^titer-0-dist-test/src/proxy.c$' && echo "$list" | grep -q '^titer-0-dist-test/Makefile$'; then
    echo "ok   make dist: the tracked files are packed"
else
    echo "FAIL make dist: a tracked file is missing"; fail=1
fi
# GNU tar lists the members (its format is matched below): gtar on FreeBSD and OpenBSD, as make dist uses there
gnutar=tar; case "$(uname -s)" in FreeBSD|OpenBSD) gnutar=gtar ;; esac
# the time of every tracked file and link is set to 2001-02-03 (a link by its own time, not its target's): touch -h
# where it exists, else (touch of OpenBSD has no -h) utimensat on the link itself through python3
settime() {
    ln -s probe "$tmp/probe.lnk"
    if touch -h -d 2001-02-03T04:05:06 "$tmp/probe.lnk" 2>/dev/null; then
        xargs -0 touch -h -d 2001-02-03T04:05:06
    elif command -v python3 >/dev/null 2>&1; then
        python3 -I -c 'import os, sys, calendar
t = calendar.timegm((2001, 2, 3, 4, 5, 6))
for p in sys.stdin.buffer.read().split(b"\0"):
    if p:
        os.utime(p, (t, t), follow_symlinks=False)'
    else
        echo "skip: neither touch -h nor python3 sets the time of a link" >&2
        return 77
    fi
}
# with SOURCE_DATE_EPOCH the tarball does not depend on the checkout: other file times and group write bits (another
# umask) give the same bytes, and the members carry that time and owner 0
make -s -C "$tmp/src" dist VERSION=0-dist-test SOURCE_DATE_EPOCH=1700000000 >/dev/null || exit 1
cp "$tmp/src/build/titer-0-dist-test.tar.gz" "$tmp/first.tar.gz"
(cd "$tmp/src" && git ls-files -z | settime && chmod g+w Makefile src/proxy.c)
rc=$?
[ $rc = 0 ] || exit $rc
make -s -C "$tmp/src" dist VERSION=0-dist-test SOURCE_DATE_EPOCH=1700000000 >/dev/null || exit 1
if cmp -s "$tmp/first.tar.gz" "$tmp/src/build/titer-0-dist-test.tar.gz" \
        && TZ=UTC $gnutar --numeric-owner -tvzf "$tmp/first.tar.gz" | grep -q '^-rw-r--r-- 0/0 .* 2023-11-14 22:13 titer-0-dist-test/src/proxy.c$'; then
    echo "ok   make dist: with SOURCE_DATE_EPOCH the same tarball from other file times and modes"
else
    echo "FAIL make dist: with SOURCE_DATE_EPOCH the tarball depends on the checkout"; fail=1
fi
# a source tree inside another checkout (here an export under the clone's ignored build/) is packed by its
# files, not by the enclosing repository's index (the tarball held only the Makefile)
mkdir -p "$tmp/src/build/nested"
git -C "$tmp/src" archive HEAD | tar -xf - -C "$tmp/src/build/nested" && cp "$top/Makefile" "$tmp/src/build/nested/Makefile" || exit 1
make -s -C "$tmp/src/build/nested" dist VERSION=0-dist-test >/dev/null 2>&1 || exit 1
if tar -tzf "$tmp/src/build/nested/build/titer-0-dist-test.tar.gz" | grep -q '^titer-0-dist-test/src/titer.h$'; then
    echo "ok   make dist: a tree inside another checkout is packed by its own files"
else
    echo "FAIL make dist: a tree inside another checkout lost its sources"; fail=1
fi
echo "test_dist: $([ $fail = 0 ] && echo 'all passed' || echo failed)"
exit $fail
