#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
# Installs and tests the x86-64 OpenWrt packages in OpenWrt itself, booted in qemu:
#   packaging/openwrt-test.sh [RELEASE ...]      (default: 24.10.8 25.12.6)
# The packages come from build/openwrt/x86-64-RELEASE (packaging/openwrt-build.sh). The release
# image is downloaded once from downloads.openwrt.org into build/openwrt/img and checked against
# the release's sha256sums. Output per release: build/openwrt/qemu-RELEASE.out.
# The packages also become a signed feed (packaging/openwrt-feed.sh: build/openwrt/feed-test-RELEASE) and a feed signed
# with another key (feed-foreign-RELEASE), for the step feed of packaging/openwrt-qemu.py: signed with throwaway keys
# made for the run (build/openwrt/feed-keys, feed-keys-foreign), or, with OPENWRT_USIGN_KEY and OPENWRT_APK_KEY set,
# with those keys, checked against the public keys of packaging/openwrt (the published feed's). OPENWRT_FEED_TEST=0
# leaves the feed out.
set -eu
cd "$(dirname "$0")/.."
[ $# -gt 0 ] || set -- 24.10.8 25.12.6
command -v qemu-system-x86_64 > /dev/null || { echo "openwrt-test: qemu-system-x86_64 is missing" >&2; exit 77; }
mkdir -p build/openwrt/img
failed=0
if [ "${OPENWRT_FEED_TEST:-1}" != 0 ]; then
	for k in feed-keys feed-keys-foreign; do
		rm -rf "build/openwrt/$k" && packaging/openwrt-feed.sh --keygen "build/openwrt/$k"
	done
fi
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
	if [ "${OPENWRT_FEED_TEST:-1}" != 0 ]; then
		f=build/openwrt/feed-test-$r o=build/openwrt/feed-foreign-$r t=build/openwrt/feed-keys
		rm -rf "$f" "$o"
		if [ -n "${OPENWRT_USIGN_KEY:-}" ] && [ -n "${OPENWRT_APK_KEY:-}" ]; then
			packaging/openwrt-feed.sh "$f" "$pkgs" > "$f.log" 2>&1
		else
			FEED_USIGN_PUB=$t/usign.pub FEED_APK_PUB=$t/apk.pem OPENWRT_USIGN_KEY=$t/usign.key OPENWRT_APK_KEY=$t/apk.key \
				packaging/openwrt-feed.sh "$f" "$pkgs" > "$f.log" 2>&1
		fi || { cat "$f.log"; echo "openwrt-test: the feed of $r was not made" >&2; exit 1; }
		t=build/openwrt/feed-keys-foreign
		FEED_USIGN_PUB=$t/usign.pub FEED_APK_PUB=$t/apk.pem OPENWRT_USIGN_KEY=$t/usign.key OPENWRT_APK_KEY=$t/apk.key \
			packaging/openwrt-feed.sh "$o" "$pkgs" > "$o.log" 2>&1 || { cat "$o.log"; echo "openwrt-test: the foreign feed of $r was not made" >&2; exit 1; }
		export OPENWRT_FEED="$PWD/$f" OPENWRT_FEED_FOREIGN="$PWD/$o"
	fi
	if packaging/openwrt-qemu.py "build/openwrt/img/$img" "$pkgs" > "build/openwrt/qemu-$r.out" 2>&1; then
		echo "openwrt-test $r: $(grep -c '^ok' "build/openwrt/qemu-$r.out") checks passed"
	else
		failed=$((failed + 1))
		grep -A3 '^not ok' "build/openwrt/qemu-$r.out" || tail -5 "build/openwrt/qemu-$r.out"
		echo "openwrt-test $r: FAILED (build/openwrt/qemu-$r.out)"
	fi
done
exit $failed
