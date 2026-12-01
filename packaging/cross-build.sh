#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
# Static musl binaries of titer for the architectures it is run on, built with the C toolchains of the
# OpenWrt SDK container images (gcc 13 + musl 1.2.5) and tested under qemu-user:
#   packaging/cross-build.sh [ARCH ...]      (default: x86_64 aarch64 armv7 mipsel mips)
# Per architecture: build/cross/ARCH/titer (static, with debug information), the unit tests linked against
# the toolchain's musl loader (copied to build/cross/ARCH/root/lib, named by absolute path), the logs, and
# build/release/titer-VERSION-linux-ARCH (stripped), the configuration set build/release/titer-VERSION-etc.tar.gz
# (make config-tarball), and build/release/SHA256SUMS of them.
# Checks: titer -V, titer -t on examples/titer.conf, the feature test, the unit tests of the features built (each bounded by
# CROSS_TEST_TIMEOUT seconds, default 600), run on the host natively (x86_64) or through binfmt with
# QEMU_CPU set to the oldest processor the binary is meant for. armv7 uses the soft-float Cortex-A9
# toolchain (bcm53xx): its disassembly must not contain one VFP or NEON instruction, so the binary runs on
# every ARMv7-A processor, with or without an FPU (the armsr-armv7 toolchain's C library uses NEON).
# FEATURES (environment, as for make) is passed on to the build;
# CROSS_JOBS bounds its parallel jobs (default: the processors the container sees).
# CROSS_BINFMT_CHECK=1 only checks the binfmt entries (in BINFMT_DIR, default /proc/sys/fs/binfmt_misc) and
# names the one each architecture would use (tests/cli/test_cross_binfmt.sh).
# proves: F-CROSS
set -eu
cd "$(dirname "$0")/.."
version=$(sed -n 's/.*TITER_VERSION "\(.*\)"/\1/p' src/titer.h)
release=24.10.8
timeout=${CROSS_TEST_TIMEOUT:-600}
[ $# -gt 0 ] || set -- x86_64 aarch64 armv7 mipsel mips
command -v docker >/dev/null || { echo "cross: docker is needed (OpenWrt SDK images)" >&2; exit 77; }
features=$(make -s --no-print-directory --eval 'print-features: ; @echo $(FEAT_ON)' print-features)
name=titer cross=build/cross rel=build/release
mkdir -p "$rel"

binfmt=${BINFMT_DIR:-/proc/sys/fs/binfmt_misc}
for arch; do
	case $arch in
	x86_64)  sdk=x86-64         cflags=                                                         cpu= ;;
	aarch64) sdk=mediatek-filogic cflags=-mcpu=cortex-a53                                       cpu=cortex-a53 ;;
	armv7)   sdk=bcm53xx-generic cflags=                                                         cpu=cortex-a9 ;;
	mipsel)  sdk=ramips-mt7621   cflags=                                                        cpu=24Kc ;;
	mips)    sdk=ath79-generic   cflags=                                                        cpu=24Kc ;;
	*) echo "cross: unknown architecture $arch (x86_64 aarch64 armv7 mipsel mips)" >&2; exit 1 ;;
	esac
	if [ "$arch" = x86_64 ] && [ -n "${CROSS_BINFMT_CHECK:-}" ]; then echo "cross $arch: native"; continue; fi
	if [ "$arch" != x86_64 ]; then
		# the entry qemu-NAME or a variant qemu-NAME-SUFFIX (qemu-aarch64-F of the fix-binary installers), enabled
		entry=
		for e in "$binfmt/qemu-${arch%v7}" "$binfmt/qemu-${arch%v7}"-*; do
			if [ -f "$e" ] && [ "$(head -1 "$e")" = enabled ]; then entry=$e; break; fi
		done
		[ -n "$entry" ] || { echo "cross: no enabled qemu-user binfmt entry for $arch (qemu-user-binfmt or qemu-user-static)" >&2; exit 77; }
		if [ -n "${CROSS_BINFMT_CHECK:-}" ]; then echo "cross $arch: binfmt $(basename "$entry")"; continue; fi
	fi
	d=$PWD/$cross/$arch
	rm -rf "$d" && mkdir -p "$d"
	# the SDK runs as uid 1000 (buildbot); the output directory is mounted at the same path as on the host,
	# so the loader path written into the test binaries is valid on the host too
	chmod 777 "$d"
	# the unit tests of the features built (the Makefile's TESTS, as make test runs them)
	tests=$(make -s --no-print-directory --eval 'print-tests: ; @echo $(TESTS)' print-tests | tr ' ' '\n' | sed "s,^,$d/test/,")
	# the SDK image by the digest of its tag (packaging/openwrt/sdk.digests): a tag a registry replaced is not used
	digest=$(awk -v t="$sdk-$release" '$1 == t { print $2 }' packaging/openwrt/sdk.digests)
	echo "$digest" | grep -q -x 'sha256:[0-9a-f]\{64\}' || { echo "cross: no digest of $sdk-$release in packaging/openwrt/sdk.digests" >&2; exit 1; }
	echo "cross $arch: building (the OpenWrt SDK $sdk-$release, $digest)"
	# shellcheck disable=SC2086
	if ! docker run --rm --memory=6g --memory-swap=6g --pids-limit=4096 -v "$PWD:/src:ro" -v "$d:$d" "openwrt/sdk@$digest" sh -ec '
		# (more: further arguments of the make line, written once, since a marker line inside a continued command
		# would end it)
		d=$1 cflags=$2 tests=$3 out=$4 feat=$5 jobs=$6 more=; tc=$(ls -d "$PWD"/staging_dir/toolchain-*)
		cc=$(ls "$tc"/bin/*-openwrt-linux-musl*-gcc); export STAGING_DIR=$PWD/staging_dir
		mkdir -p "$d/root/lib"; cp -L "$tc"/lib/ld-musl-*.so.1 "$tc"/lib/libgcc_s.so.1 "$d/root/lib/"
		[ ! -e "$tc"/lib/libatomic.so.1 ] || cp -L "$tc"/lib/libatomic.so.1 "$d/root/lib/"   # 32-bit mips
		ld=$(ls "$d"/root/lib/ld-musl-*.so.1)
		cd /src
		make -s -j"${jobs:-$(nproc)}" CC="$cc" WERROR=-Werror CFLAGS="-O2 -g $cflags" ${feat:+"FEATURES=$feat"} $more \
			HARDEN="-fstack-protector-strong -U_FORTIFY_SOURCE" HARDEN_LD="-static -Wl,-z,relro,-z,now,-z,noexecstack" \
			TEST_LDFLAGS="-Wl,--dynamic-linker=$ld -Wl,-rpath,$d/root/lib" \
			OBJDIR="$d/obj" BIN="$d/titer" TESTDIR="$d/test" "$d/titer" $tests
		"${cc%gcc}strip" -o "$d/$out" "$d/titer"
		"${cc%gcc}objdump" -d "$d/titer" > "$d/titer.dis"
	' sh "$d" "$cflags" "$tests" "$name-$version-linux-$arch" "${FEATURES:-}" "${CROSS_JOBS:-}" > "$d/build.log" 2>&1; then
		tail -30 "$d/build.log"; echo "cross $arch: build failed (log: $d/build.log)" >&2; exit 1
	fi
	if [ "$arch" = armv7 ]; then
		# soft float: not one VFP or NEON instruction (mnemonics v...; the third column of the listing),
		# except in musl's __setjmp and _longjmp, which save and restore d8-d15 only when the kernel's
		# HWCAP says the processor has VFP
		if awk -F'\t' '/^[0-9a-f]+ <.*>:$/ { fn = $0; sub(/^[0-9a-f]+ </, "", fn); sub(/>:$/, "", fn); next }
		    $3 ~ /^v[a-z]/ && fn != "__setjmp" && fn != "_longjmp" { print fn ": " $3; found = 1 }
		    END { exit !found }' "$d/titer.dis" > "$d/vfp.txt"; then
			head -5 "$d/vfp.txt"
			echo "cross armv7: $(wc -l < "$d/vfp.txt") VFP or NEON instructions ($d/vfp.txt)" >&2
			exit 1
		fi
	fi
	rm -f "$d/titer.dis"
	file "$d/titer" | grep -q 'statically linked' || { echo "cross $arch: titer is not static" >&2; exit 1; }
	# the release binary is stripped (no symbol table, no debug sections)
	packaging/check-stripped.sh "cross $arch":"$d/$name-$version-linux-$arch" || exit 1
	export QEMU_CPU=$cpu
	[ -n "$cpu" ] || unset QEMU_CPU
	"$d/titer" -V | grep -qx "titer $version"
	"$d/titer" -t -c examples/titer.conf > /dev/null
	tests/cli/test_features.sh "$d/titer" "$features" > "$d/features.log" 2>&1 \
		|| { tail -20 "$d/features.log"; echo "cross $arch: feature test failed" >&2; exit 1; }
	passed=0
	for t in $tests; do
		n=$(basename "$t")
		if ! timeout "$timeout" "$t" > "$d/$n.log" 2>&1; then
			tail -20 "$d/$n.log"; echo "cross $arch: $n failed (log: $d/$n.log)" >&2; exit 1
		fi
		passed=$((passed + 1))
	done
	mv "$d/$name-$version-linux-$arch" "$rel/"
	echo "cross $arch: $name -V, -t and the feature test ran, $passed unit tests passed${cpu:+ (qemu cpu $cpu)}," \
		"$(stat -c %s "$rel/$name-$version-linux-$arch") bytes stripped"
done
[ -z "${CROSS_BINFMT_CHECK:-}" ] || exit 0
# the configuration set beside the binaries: etc/titer with the examples of FEATURES (make config-tarball)
make -s --no-print-directory config-tarball
# titer's licence and the third-party notices beside them (each binary prints both: titer --licences)
cp LICENSE THIRD-PARTY-NOTICES "$rel/"
(cd "$rel" && sha256sum "$name-$version"-linux-* "$name-$version"-etc.tar.gz LICENSE THIRD-PARTY-NOTICES > SHA256SUMS)
