#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
# Checks the debug packages of a deb or an RPM build of titer (docs/INSTALL.md "Debug packages"):
#   deb: one titer-dbgsym package (.deb on Debian, .ddeb on Ubuntu) beside titer_*.deb; its file
#        /usr/lib/debug/.build-id/XX/REST.debug is named after the build ID of the packaged titer binary, carries
#        the same build ID itself and holds debug information (.debug_info);
#   rpm: titer-debuginfo and titer-debugsource beside titer-VERSION; the same three checks of the debug file, and the
#        debug source package holds the sources the debug information names (src/main.c among them, not empty);
#   both: the packaged binary (/usr/sbin/titer; /usr/bin/titer on Fedora 42 and later) holds no debug information
#        itself (it was moved, not copied), and no debug
#        package was made for a package without a binary (titer-doc, titer-monitoring).
# The packages are unpacked into a temporary directory (dpkg-deb; rpm2archive or rpm2cpio), read with readelf.
# Prints an "ok" or "FAIL" line per check in the format of the package tests; the exit status is the number of
# failures.
#   packaging/check-debug.sh deb|rpm DIR       (DIR holds the packages of one build, at any depth)
# Run by packaging/container-build.sh on the packages it built.
# proves: F-DEBUGPKG
[ $# = 2 ] && [ -d "$2" ] || { echo "usage: packaging/check-debug.sh deb|rpm DIR" >&2; exit 2; }
kind=$1 dir=$2
fail=0
ok() { echo "ok   $*"; }
no() { echo "FAIL $*"; fail=$((fail + 1)); }
command -v readelf > /dev/null || { echo "FAIL check-debug: readelf (binutils) is needed"; exit 1; }
tmp=$(mktemp -d) || exit 1
trap 'rm -rf "$tmp"' EXIT
one() {     # the single file of DIR matching the name pattern $1 (and not $2), or nothing with a FAIL line
    found=$(find "$dir" -type f -name "$1" ${2:+! -name "$2"} | sort)
    case $(printf '%s' "$found" | grep -c .) in
    1) printf '%s\n' "$found" ;;
    0) echo "FAIL $kind: no package $1 in $dir" >&2 ;;
    *) echo "FAIL $kind: more than one package $1 in $dir" >&2 ;;
    esac
}
unrpm() {   # unpacks the RPM $1 into the directory $2
    mkdir -p "$2"
    if command -v rpm2archive > /dev/null 2>&1 && rpm2archive - < "$1" 2> /dev/null | tar -C "$2" -xzf - 2> /dev/null; then return 0; fi
    rpm2cpio "$1" | (cd "$2" && cpio -idm --quiet)
}
buildid() { readelf -n "$1" 2> /dev/null | sed -n 's/^ *Build ID: *\([0-9a-f]*\)$/\1/p' | head -1; }
hasdebug() { readelf -S --wide "$1" 2> /dev/null | grep -q -E '\.z?debug_info'; }

case $kind in
deb)
    main=$(one 'titer_*.deb' 2>&1); sym=$(one 'titer-dbgsym_*.*deb' 2>&1)
    nobin='titer-doc-dbgsym_* titer-monitoring-dbgsym_*' ;;
rpm)
    main=$(one 'titer-[0-9]*.rpm' '*.src.rpm' 2>&1); sym=$(one 'titer-debuginfo-[0-9]*.rpm' 2>&1)
    src=$(one 'titer-debugsource-[0-9]*.rpm' 2>&1)
    nobin='titer-monitoring-debuginfo-* titer-monitoring-debugsource-*' ;;
*) echo "usage: packaging/check-debug.sh deb|rpm DIR" >&2; exit 2 ;;
esac
for p in "$main" "$sym" ${src+"$src"}; do
    case $p in FAIL*) echo "$p"; fail=$((fail + 1)) ;; esac
done
if [ $fail = 0 ]; then
    if [ "$kind" = deb ]; then
        dpkg-deb -x "$main" "$tmp/main" && dpkg-deb -x "$sym" "$tmp/sym" || no "deb: a package could not be unpacked"
    else
        unrpm "$main" "$tmp/main" && unrpm "$sym" "$tmp/sym" && unrpm "$src" "$tmp/src" || no "rpm: a package could not be unpacked"
    fi
fi
if [ $fail = 0 ]; then
    # /usr/sbin/titer, or /usr/bin/titer where the distribution has one directory for both (Fedora 42 and later)
    bin=$tmp/main/usr/sbin/titer; where=/usr/sbin/titer
    [ -f "$bin" ] || { bin=$tmp/main/usr/bin/titer; where=/usr/bin/titer; }
    readelf -h "$bin" > /dev/null 2>&1 || { no "$kind: $(basename "$main") holds no titer binary (an ELF file in /usr/sbin or /usr/bin)"; bin=; }
fi
if [ $fail = 0 ]; then
    id=$(buildid "$bin")
    if [ -n "$id" ]; then ok "$kind: $where of $(basename "$main") has the build ID $id"
    else no "$kind: $where of $(basename "$main") has no build ID"; fi
    if hasdebug "$bin"; then no "$kind: $where of $(basename "$main") still holds debug information"
    else ok "$kind: $where of $(basename "$main") holds no debug information itself"; fi
    if [ -n "$id" ]; then
        dbg=$tmp/sym/usr/lib/debug/.build-id/$(printf '%s' "$id" | cut -c1-2)/$(printf '%s' "$id" | cut -c3-).debug
        if [ ! -s "$dbg" ]; then
            no "$kind: $(basename "$sym") has no debug file of the build ID $id (holds: $(cd "$tmp/sym" && find . -name '*.debug' | head -3 | paste -sd' ' -))"
        else
            ok "$kind: $(basename "$sym") holds the debug file of the build ID $id"
            [ "$(buildid "$dbg")" = "$id" ] && ok "$kind: the debug file carries the same build ID" \
                || no "$kind: the debug file carries the build ID '$(buildid "$dbg")', not $id"
            hasdebug "$dbg" && ok "$kind: the debug file holds debug information (.debug_info, $(stat -L -c %s "$dbg") bytes)" \
                || no "$kind: the debug file holds no debug information (.debug_info)"
        fi
    fi
    if [ "$kind" = rpm ]; then
        m=$(find "$tmp/src/usr/src/debug" -type f -path '*/src/main.c' -size +0 2> /dev/null | head -1)
        n=$(find "$tmp/src/usr/src/debug" -type f -name '*.[ch]' -size +0 2> /dev/null | grep -c .)
        [ -n "$m" ] && ok "rpm: $(basename "$src") holds the sources ($n files, src/main.c among them)" \
            || no "rpm: $(basename "$src") holds no src/main.c under /usr/src/debug ($n source files)"
    fi
fi
extra=
for pat in $nobin; do extra="$extra$(find "$dir" -type f -name "$pat" | paste -sd' ' -)"; done
[ -z "$extra" ] && ok "$kind: no debug package of a package without a binary" || no "$kind: debug package of a package without a binary: $extra"
exit $fail
