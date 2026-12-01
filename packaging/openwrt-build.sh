#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
# Builds the OpenWrt packages (packaging/openwrt/net/titer: titer, titer-forward, titer-mini) with the OpenWrt SDK container images:
#   packaging/openwrt-build.sh [SDK_TAG ...]      (default: x86-64-24.10.8 x86-64-25.12.6)
# SDK_TAG is a tag of the openwrt/sdk image (TARGET-SUBTARGET-RELEASE, e.g. ramips-mt7621-24.10.8).
# The source is build/titer-VERSION.tar.gz ("make dist"); its sha256 goes into PKG_HASH of the copy
# of the feed, so the SDK verifies the file it builds. Packages land in build/openwrt/SDK_TAG/
# (.ipk for 24.10, .apk for 25.12 and later), the build log in build/openwrt/SDK_TAG.log.
# OPENWRT_JOBS bounds the parallel jobs of the build (default: the processors the container sees).
# Each SDK image is run by the digest of its tag in packaging/openwrt/sdk.digests (a tag without one is refused), so
# that a tag a registry replaced is not used.
set -eu
cd "$(dirname "$0")/.."
version=$(sed -n 's/.*TITER_VERSION "\(.*\)"/\1/p' src/titer.h)
tarball=build/titer-$version.tar.gz
[ -f "$tarball" ] || { echo "openwrt-build: $tarball is missing (make dist)" >&2; exit 1; }
[ $# -gt 0 ] || set -- x86-64-24.10.8 x86-64-25.12.6
hash=$(sha256sum "$tarball" | cut -d' ' -f1)

for tag; do
	digest=$(awk -v t="$tag" '$1 == t { print $2 }' packaging/openwrt/sdk.digests)
	echo "$digest" | grep -q -x 'sha256:[0-9a-f]\{64\}' || { echo "openwrt-build: no digest of $tag in packaging/openwrt/sdk.digests" >&2; exit 1; }
	out=build/openwrt/$tag
	rm -rf "$out" "$out-testroot" && mkdir -p "$out" "$out-testroot"
	feed=build/openwrt/feed-$tag
	rm -rf "$feed" && mkdir -p "$feed" && cp -r packaging/openwrt/net "$feed/"
	sed -i "s/^PKG_HASH:=.*/PKG_HASH:=$hash/" "$feed/net/titer/Makefile"
	echo "openwrt-build: $tag"
	relmat=
	# the SDK runs as uid 1000 (buildbot); the output directory is handed over and taken back
	chmod 777 "$out" "$out-testroot"
	# shellcheck disable=SC2086
	docker run --rm --name "titer-openwrt-$tag-$$" --memory=6g --memory-swap=6g --pids-limit=4096 -v "$PWD/$feed:/feed:ro" -v "$PWD/$tarball:/dl/$(basename "$tarball"):ro" \
		-v "$PWD/$out:/out" -v "$PWD/$out-testroot:/testroot" -e JOBS="${OPENWRT_JOBS:-}" $relmat "openwrt/sdk@$digest" sh -ec '
		echo "src-link titer /feed" > feeds.conf
		./scripts/feeds update titer >/dev/null
		./scripts/feeds install -a -p titer >/dev/null
		cp /dl/* dl/
		make defconfig >/dev/null
		for p in titer titer-forward titer-mini; do echo "CONFIG_PACKAGE_$p=m" >> .config; done
		make defconfig >/dev/null
		make -j"${JOBS:-$(nproc)}" package/titer/compile V=s
		find bin/packages -name "titer*.ipk" -o -name "titer*.apk" | xargs cp -t /out
		# the unstripped binaries (the build directory itself is removed after packaging)
		for v in full forward mini; do
			cp build_dir/target-*/titer-$v/titer-*/.pkgdir/titer*/usr/sbin/titer "/out/titer.$v"; done
		# the binary each package holds, taken out of it (ipk: tar; apk v3: the SDK'"'"'s apk extract), for the strip check
		for p in /out/titer*.ipk /out/titer*.apk; do
			[ -e "$p" ] || continue
			x=/tmp/x-$(basename "$p"); mkdir -p "$x"
			case $p in
			*.ipk) tar -xzf "$p" -C "$x" ./data.tar.gz && tar -xzf "$x/data.tar.gz" -C "$x" ./usr/sbin/titer ;;
			*) staging_dir/host/bin/apk extract --allow-untrusted --destination "$x" "$p" > /dev/null ;;
			esac
			cp "$x/usr/sbin/titer" "/out/$(basename "$p").titer"
		done
		# the musl loader and runtime libraries, to run the binary outside OpenWrt (e.g. on a board)
		mkdir /out/lib && cp -L staging_dir/toolchain-*/lib/ld-musl-*.so.1 staging_dir/toolchain-*/lib/libgcc_s.so.1 \
			staging_dir/toolchain-*/lib/libatomic.so.1 /out/lib/ 2>/dev/null || true
	' > "$out.log" 2>&1 &
	pid=$!
	if ! wait "$pid"; then
		tail -40 "$out.log"
		echo "openwrt-build: $tag failed (log: $out.log)" >&2
		exit 1
	fi
	# the binaries the packages hold are stripped (OpenWrt's sstrip leaves no section headers at all)
	set --
	for f in "$out"/*.titer; do [ -e "$f" ] && set -- "$@" "$tag $(basename "$f" .titer)":"$f"; done
	[ $# -eq 3 ] || { echo "openwrt-build: $tag: $# binaries taken out of the packages, 3 expected" >&2; exit 1; }
	packaging/check-stripped.sh "$@" || { echo "openwrt-build: $tag: a binary is not stripped" >&2; exit 1; }
	rm -f "$out"/*.titer
	# the example sets of the variants, for packaging/test-installed-openwrt.sh
	for v in full forward mini; do
		case $v in mini) f=minimal ;; *) f=$v ;; esac
		make -s --no-print-directory list-examples FEATURES=$f > "$out/examples-$v.txt"
	done
	ls "$out"
done
