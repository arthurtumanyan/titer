#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
# The packaging files of the tree given the snapshot version of one commit of main, for the rolling build
# (latest.yml): a version that sorts below the release VERSION of the tree, so that the release of that version
# replaces a snapshot package, and that names files other than those of the release.
#   deb  debian/changelog, first entry: VERSION~gitDATE.SHA          (dpkg: ~ sorts below the release)
#   rpm  packaging/titer.spec, Release and the first %changelog line: VERSION-0.DATEgitSHA   (0 below 1)
#   apk  packaging/alpine/APKBUILD, pkgver: VERSION_preDATE, with the tarball and directory of VERSION kept
#        (apk versions hold no letters after a suffix, so the commit is not in them; _pre sorts below the
#        release, where _git would sort above it)
#   OpenWrt  packaging/openwrt/net/titer/Makefile, PKG_RELEASE: 0 (VERSION-r0 below the release's VERSION-r1; one
#        version for every snapshot of VERSION, as neither opkg's nor apk's version holds the commit here in a form
#        that the other sorts below the release)
# DATE is the commit's date (YYYYMMDD, UTC), SHA its id (the first seven hex digits are taken). The version
# files have to agree first (.github/scripts/version.sh); src/titer.h keeps VERSION, so titer -V of a snapshot
# names the version it precedes. Only the work tree changes; nothing is committed.
# Exit 0: the four versions on standard output, "deb V", "rpm V-R", "apk V-r0", "openwrt V-r0"; 1: the files
# disagree or an edit did not apply (named); 2: usage.
# usage: .github/scripts/snapshot.sh DATE SHA     (in the top directory of the tree)
set -u
usage() { echo "usage: .github/scripts/snapshot.sh YYYYMMDD SHA  (in the top directory)" >&2; exit 2; }
[ $# = 2 ] && [ -f src/titer.h ] || usage
echo "$1" | grep -q -x -E '20[0-9]{2}(0[1-9]|1[0-2])(0[1-9]|[12][0-9]|3[01])' || usage
echo "$2" | grep -q -x -E '[0-9a-f]{7,40}' || usage
date=$1 sha=$(echo "$2" | cut -c1-7)
v=$(sh .github/scripts/version.sh) || exit 1
deb="$v~git$date.$sha" rel="0.${date}git$sha" apk="${v}_pre$date"
# edit FILE AWK-PROGRAM: FILE rewritten by the program, which sets n to the number of lines it changed (1 wanted)
edit() {
    if awk -v v="$v" -v deb="$deb" -v rel="$rel" -v apk="$apk" "$2"'
            END { if (n != 1) exit 1 }' "$1" > "$1.snapshot"; then
        mv "$1.snapshot" "$1" || exit 1
    else
        rm -f "$1.snapshot"; echo "snapshot: $1 was not changed as expected" >&2; exit 1
    fi
}
# the first entry's version; its text and date stay
edit debian/changelog 'NR == 1 { if (sub("^titer \\(" v "(-[0-9]+)?\\)", "titer (" deb ")")) n++ } { print }'
edit packaging/titer.spec '
    /^Release:/ && !r { r = 1; if (sub(/[^[:space:]:]+%\{\?dist\}$/, rel "%{?dist}")) n++ }
    /^%changelog/ { c = 1 }
    c == 1 && /^\* / { c = 2; if (sub(" - " v "-[0-9]+$", " - " v "-" rel)) n += 0; else n = -9 }
    { print }'
# shellcheck disable=SC2016  # (the $ of the APKBUILD's variables is awk's text)
edit packaging/alpine/APKBUILD '
    /^pkgver=/ { if ($0 == "pkgver=" v) { print "pkgver=" apk; n++; next } }
    /^source="\$pkgname-\$pkgver\.tar\.gz"$/ {
        print "source=\"$pkgname-" v ".tar.gz\""; print "builddir=\"$srcdir/$pkgname-" v "\""; s = 1; next }
    { print }
    END { if (!s) n = -9 }'
edit packaging/openwrt/net/titer/Makefile '/^PKG_RELEASE:=/ && !r { r = 1; print "PKG_RELEASE:=0"; n++; next } { print }'
echo "deb $deb"
echo "rpm $v-$rel"
echo "apk $apk-r0"
echo "openwrt $v-r0"
