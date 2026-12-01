#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
# Installs and tests the x86-64 OpenWrt packages in OpenWrt itself, booted in qemu:
#   packaging/openwrt-test.sh [RELEASE ...]      (default: 24.10.8 25.12.6)
# The packages come from build/openwrt/x86-64-RELEASE (packaging/openwrt-build.sh). The release
# image is downloaded once from downloads.openwrt.org into build/openwrt/img and checked against
# the release's sha256sums. Output per release: build/openwrt/qemu-RELEASE.out.
set -eu
cd "$(dirname "$0")/.."
[ $# -gt 0 ] || set -- 24.10.8 25.12.6
command -v qemu-system-x86_64 > /dev/null || { echo "openwrt-test: qemu-system-x86_64 is missing" >&2; exit 77; }
mkdir -p build/openwrt/img
failed=0
for r; do
	pkgs=build/openwrt/x86-64-$r
	ls "$pkgs"/titer*.[ia]pk > /dev/null 2>&1 || { echo "openwrt-test: no packages in $pkgs (packaging/openwrt-build.sh x86-64-$r)" >&2; exit 1; }
	img=openwrt-$r-x86-64-generic-ext4-combined.img.gz
	url=https://downloads.openwrt.org/releases/$r/targets/x86/64
	(
		cd build/openwrt/img
		[ -f "sha256sums-$r" ] || curl -sfS -o "sha256sums-$r" "$url/sha256sums"
		[ -f "$img" ] || curl -sfS -o "$img" "$url/$img"
		grep " \*$img\$" "sha256sums-$r" | sha256sum -c --quiet -
	)
	if packaging/openwrt-qemu.py "build/openwrt/img/$img" "$pkgs" > "build/openwrt/qemu-$r.out" 2>&1; then
		echo "openwrt-test $r: $(grep -c '^ok' "build/openwrt/qemu-$r.out") checks passed"
	else
		failed=$((failed + 1))
		grep -A3 '^not ok' "build/openwrt/qemu-$r.out" || tail -5 "build/openwrt/qemu-$r.out"
		echo "openwrt-test $r: FAILED (build/openwrt/qemu-$r.out)"
	fi
done
exit $failed
