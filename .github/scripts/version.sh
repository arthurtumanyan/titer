#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
# The version of the tree, printed once it is the same in every place that states it: TITER_VERSION of src/titer.h,
# Version of packaging/titer.spec, pkgver of packaging/alpine/APKBUILD, PKG_VERSION of the OpenWrt package
# (packaging/openwrt/net/titer/Makefile) and the first entry of debian/changelog (there with an optional package
# revision -N), and once CHANGELOG.md has a section "## VERSION".
# With TAG, the tag of a release as well: it is vVERSION, three numbers. A release whose tag and tree disagree is
# refused here, before anything is built.
# Exit 0: the version on standard output; 1: a difference, named on standard error; 2: usage.
# usage: .github/scripts/version.sh [TAG]     (run in the top directory of the tree)
set -u
[ $# -le 1 ] && [ -f src/titer.h ] || { echo "usage: .github/scripts/version.sh [TAG]  (in the top directory)" >&2; exit 2; }
v=$(sed -n 's/.*TITER_VERSION "\(.*\)"/\1/p' src/titer.h)
spec=$(sed -n 's/^Version:[[:space:]]*//p' packaging/titer.spec)
apk=$(sed -n 's/^pkgver=//p' packaging/alpine/APKBUILD)
deb=$(sed -n '1s/^titer (\([^)]*\)).*/\1/p' debian/changelog)
owrt=$(sed -n 's/^PKG_VERSION:=//p' packaging/openwrt/net/titer/Makefile 2> /dev/null)
fail=0
bad() { echo "version: $*" >&2; fail=1; }
[ -n "$v" ] || bad "no TITER_VERSION in src/titer.h"
[ "$spec" = "$v" ] || bad "packaging/titer.spec has Version $spec, src/titer.h has $v"
[ "$apk" = "$v" ] || bad "packaging/alpine/APKBUILD has pkgver $apk, src/titer.h has $v"
[ "$owrt" = "$v" ] || bad "packaging/openwrt/net/titer/Makefile has PKG_VERSION $owrt, src/titer.h has $v"
case $deb in
"$v" | "$v"-[0-9]*) ;;
*) bad "debian/changelog starts with $deb, src/titer.h has $v" ;;
esac
grep -q -x -F "## $v" CHANGELOG.md 2> /dev/null || bad "CHANGELOG.md has no section \"## $v\""
if [ $# = 1 ]; then
    echo "$1" | grep -q -x -E 'v[0-9]+\.[0-9]+\.[0-9]+' || bad "the tag $1 is not vX.Y.Z"
    [ "$1" = "v$v" ] || bad "the tag is $1, the tree is version $v (v$v expected)"
fi
[ $fail = 0 ] || exit 1
echo "$v"
