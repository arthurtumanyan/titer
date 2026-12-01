#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
# Checks that each titer binary given is stripped: no symbol table (.symtab) and no debug section (.debug_*,
# .zdebug_*) in its section headers, or no section headers at all (OpenWrt's sstrip) (readelf -S of the host's binutils, any target architecture). Prints an
# "ok" or "FAIL" line per file in the format of the package tests; the exit status is the number of failures.
#   packaging/check-stripped.sh LABEL:FILE ...       (LABEL names the file in the output)
# Used by packaging/docker-test.sh (the installed binaries), packaging/test-container.sh (the image's),
# packaging/cross-build.sh (the static binaries) and packaging/openwrt-build.sh (the packaged ones).
# proves: F-STRIPPED
fail=0
command -v readelf > /dev/null || { echo "FAIL check-stripped: readelf (binutils) is needed"; exit 1; }
for arg; do
    label=${arg%%:*} f=${arg#*:}
    if [ ! -s "$f" ]; then
        echo "FAIL $label: stripped binary ($f missing)"; fail=$((fail + 1)); continue
    fi
    secs=$(readelf -S --wide "$f" 2> /dev/null) || { echo "FAIL $label: $f is not an ELF file"; fail=$((fail + 1)); continue; }
    bad=$(printf '%s\n' "$secs" | grep -o -E '\.(symtab|z?debug_[a-z_]*)' | sort -u | paste -sd' ' -)
    if [ -z "$bad" ] && printf '%s\n' "$secs" | grep -q '\.text'; then
        echo "ok   $label: stripped binary (no .symtab, no debug sections)"
    elif readelf -h "$f" 2> /dev/null | grep -q 'Number of section headers: *0$'; then
        # OpenWrt's sstrip removes the section headers as well
        echo "ok   $label: stripped binary (no section headers at all, sstrip)"
    else
        echo "FAIL $label: binary not stripped (${bad:-no section headers read})"; fail=$((fail + 1))
    fi
done
exit $fail
