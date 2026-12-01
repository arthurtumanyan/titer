#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
# The files of a release among what one package build left in IN (packaging/container-build.sh), copied to OUT:
#   deb  titer and its debug package titer-dbgsym of ARCH; titer-doc and titer-monitoring (Architecture all)
#   rpm  titer, titer-debuginfo and titer-debugsource of ARCH; titer-monitoring (noarch)
#   apk  titer, titer-doc and titer-openrc, named NAME-VERSION-rN.ARCH.apk here (the file name of an apk holds no
#        architecture, and a release holds the packages of two); titer-monitoring as NAME-VERSION-rN.noarch.apk.
#        The second release of the same source that the build makes for its upgrade test (-r1) and the public
#        half of the key made for that build are left out: the apk files are signed with a key that exists for
#        one build only, and are installed with apk add --allow-untrusted.
# NOARCH is keep or drop: the packages without an architecture are taken from one build only (keep), since a
# second build of them has other time stamps under the same name.
# The main package of ARCH has to be among the files: a build for another architecture than the one asked for
# stops here.
# Exit 0: the names of OUT on standard output; 1: a file is missing or a copy failed; 2: usage.
# usage: .github/scripts/pick.sh deb|rpm|apk ARCH keep|drop IN OUT
set -u
usage() { echo "usage: .github/scripts/pick.sh deb|rpm|apk ARCH keep|drop IN OUT" >&2; exit 2; }
[ $# = 5 ] && [ -d "$4" ] || usage
kind=$1 arch=$2 noarch=$3 in=$4 out=$5
case $noarch in keep | drop) ;; *) usage ;; esac
mkdir -p "$out" || exit 1
n=0
take() {    # take FILE [NAME]
    [ -f "$1" ] || return 0
    cp "$1" "$out/${2:-$(basename "$1")}" || exit 1
    n=$((n + 1))
}
main=0
case $kind in
deb)
    for f in "$in"/titer_*_"$arch".deb; do [ -f "$f" ] && main=1; take "$f"; done
    for f in "$in"/titer-dbgsym_*_"$arch".deb "$in"/titer-dbgsym_*_"$arch".ddeb; do take "$f"; done
    [ "$noarch" = drop ] || for f in "$in"/titer-doc_*_all.deb "$in"/titer-monitoring_*_all.deb; do take "$f"; done ;;
rpm)
    for f in "$in"/titer-[0-9]*."$arch".rpm; do [ -f "$f" ] && main=1; take "$f"; done
    for f in "$in"/titer-debuginfo-*."$arch".rpm "$in"/titer-debugsource-*."$arch".rpm; do take "$f"; done
    [ "$noarch" = drop ] || for f in "$in"/titer-monitoring-*.noarch.rpm; do take "$f"; done ;;
apk)
    for f in "$in"/titer-*.apk; do
        [ -f "$f" ] || continue
        name=$(basename "$f" .apk)
        case $name in
        *-r1) ;;
        titer-monitoring-*) [ "$noarch" = drop ] || take "$f" "$name.noarch.apk" ;;
        titer-[0-9]*) main=1; take "$f" "$name.$arch.apk" ;;
        *) take "$f" "$name.$arch.apk" ;;
        esac
    done ;;
*) usage ;;
esac
[ $main = 1 ] || { echo "pick: no titer package of $arch ($kind) in $in" >&2; exit 1; }
ls "$out"
