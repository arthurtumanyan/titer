#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
# The files of a release, gathered from the directories of the build jobs (one directory per job under IN) into the
# flat directory OUT, then OUT/SHA256SUMS over all of them, sorted by name. With --sums, SHA256SUMS of OUT is
# written again over the files OUT holds then (a file added after the gathering), itself and its signature apart.
# One name is one file: a file met a second time with the same bytes is taken once, and two different files with one
# name stop the script (a release never holds one of two files by chance; the build jobs keep the packages without
# an architecture, titer-doc and titer-monitoring, from one architecture only).
# A file is published under a name of letters, digits, ".", "_" and "-" only (GitHub changes other characters of an
# asset's name, and SHA256SUMS would then name a file the release does not hold): the "~" of a snapshot version
# (titer_1.0.0~git20261201.0123456_amd64.deb, .github/scripts/snapshot.sh) becomes "-", any other character stops
# the script.
# Exit 0: the names and sizes of OUT on standard output; 1: a clash, a name of other characters, no file, or a
# failed copy; 2: usage.
# usage: .github/scripts/assets.sh IN OUT | --sums OUT
set -u -f
sums() {    # SHA256SUMS of the directory $1
    list=$(cd "$1" && find . -maxdepth 1 -type f ! -name SHA256SUMS ! -name SHA256SUMS.asc | sed 's,^\./,,' | LC_ALL=C sort)
    [ -n "$list" ] || return 1
    # shellcheck disable=SC2086
    all=$(cd "$1" && LC_ALL=C sha256sum -- $list) || return 1
    printf '%s\n' "$all" > "$1/SHA256SUMS"
}
if [ $# = 2 ] && [ "$1" = --sums ] && [ -d "$2" ]; then
    sums "$2" || { echo "assets: no SHA256SUMS of $2" >&2; exit 1; }
    exit 0
fi
[ $# = 2 ] && [ -d "$1" ] || { echo "usage: .github/scripts/assets.sh IN OUT | --sums OUT" >&2; exit 2; }
in=$1 out=$2
mkdir -p "$out" || exit 1
[ -z "$(ls -A "$out")" ] || { echo "assets: $out is not empty" >&2; exit 1; }
list=$(find "$in" -type f | LC_ALL=C sort)
[ -n "$list" ] || { echo "assets: no file under $in" >&2; exit 1; }
fail=0
# (a file name of a package holds no blank and no newline; one that does stops the script below)
for f in $list; do
    [ -f "$f" ] || { echo "assets: unexpected file name near $f" >&2; exit 1; }
    name=$(basename "$f" | tr '~' -)
    case $name in
    *[!A-Za-z0-9._-]*) echo "assets: a file name of other characters than letters, digits, . _ - : $f" >&2; exit 1 ;;
    esac
    if [ ! -e "$out/$name" ]; then
        cp "$f" "$out/$name" || exit 1
    elif ! cmp -s "$f" "$out/$name"; then
        echo "assets: two different files named $name" >&2; fail=1
    fi
done
[ $fail = 0 ] || exit 1
sums "$out" || exit 1
(cd "$out" && ls -l)
