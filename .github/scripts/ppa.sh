#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
# The source packages of a Launchpad PPA, one per Ubuntu series, from the source tarball of a release: the tarball
# is unpacked, debian/changelog gets a first entry with the version VERSION~SERIESn for that series (below the
# version of the release, above nothing else: the package of a later Ubuntu release replaces it on an upgrade),
# and debuild -S makes the source package without signing it (OUT/SERIES/titer_VERSION~SERIESn_source.changes
# with its .dsc and tarball). The build dependencies are not needed here: Launchpad builds the binaries.
# PPA_REVISION is n (1 by default; a second upload of one version to one series needs the next number). The entry
# carries the maintainer of the entry below it and the time SOURCE_DATE_EPOCH (now without it).
# Signing (debsign) and the upload (dput) are steps of the release workflow.
# Exit 0: the .changes files on standard output; 1: a step failed; 2: usage.
# Needs dpkg-dev, devscripts and debhelper.
# usage: [PPA_REVISION=N] .github/scripts/ppa.sh TARBALL OUT SERIES...
set -u
[ $# -ge 3 ] && [ -f "$1" ] || { echo "usage: .github/scripts/ppa.sh TARBALL OUT SERIES..." >&2; exit 2; }
tarball=$(cd "$(dirname "$1")" && pwd)/$(basename "$1")
mkdir -p "$2" || exit 1
out=$(cd "$2" && pwd)
shift 2
n=${PPA_REVISION:-1}
case $n in '' | *[!0-9]*) echo "ppa: PPA_REVISION is not a number" >&2; exit 2 ;; esac
for series in "$@"; do
    case $series in
    *[!a-z]* | '') echo "ppa: $series is no name of an Ubuntu series" >&2; exit 2 ;;
    esac
    dir=$out/$series
    rm -rf "$dir" && mkdir -p "$dir/src" || exit 1
    tar -C "$dir/src" --strip-components=1 -xzf "$tarball" || exit 1
    log=$dir/src/debian/changelog
    version=$(sed -n '1s/^titer (\([^)]*\)).*/\1/p' "$log")
    who=$(sed -n 's/^ -- \(.*>\)  .*/\1/p' "$log" | head -1)
    [ -n "$version" ] && [ -n "$who" ] || { echo "ppa: debian/changelog of the tarball is not read" >&2; exit 1; }
    when=$(LC_ALL=C date -R ${SOURCE_DATE_EPOCH:+-d "@$SOURCE_DATE_EPOCH"})
    { printf 'titer (%s~%s%s) %s; urgency=medium\n\n  * Build of titer %s for Ubuntu %s.\n\n -- %s  %s\n\n' \
          "$version" "$series" "$n" "$series" "$version" "$series" "$who" "$when"
      cat "$log"; } > "$log.new" && mv "$log.new" "$log" || exit 1
    (cd "$dir/src" && debuild --no-lintian -S -sa -d -us -uc > "$dir/debuild.log" 2>&1) \
        || { echo "ppa: debuild -S failed for $series:" >&2; tail -20 "$dir/debuild.log" >&2; exit 1; }
    ls "$dir"/titer_*_source.changes || exit 1
done
