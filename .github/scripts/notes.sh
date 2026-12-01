#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
# The release notes of one version: the text of its section in the changelog, from the line after "## VERSION" to
# the next "## " heading, without the blank lines around it.
# Exit 0: the notes on standard output; 1: no such section, or an empty one; 2: usage.
# usage: .github/scripts/notes.sh VERSION [CHANGELOG]     (CHANGELOG.md by default)
set -u
[ $# -ge 1 ] && [ $# -le 2 ] || { echo "usage: .github/scripts/notes.sh VERSION [CHANGELOG]" >&2; exit 2; }
file=${2:-CHANGELOG.md}
[ -r "$file" ] || { echo "notes: $file cannot be read" >&2; exit 1; }
out=$(awk -v want="## $1" '
    $0 == want { on = 1; next }
    on && /^## / { exit }
    on { print }' "$file" | sed -e '/./,$!d')
[ -n "$out" ] || { echo "notes: $file has no text under \"## $1\"" >&2; exit 1; }
printf '%s\n' "$out"
