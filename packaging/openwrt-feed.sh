#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
# The signed package feed of the OpenWrt packages (docs/INSTALL.md "OpenWrt"), published with the files of a release:
#   packaging/openwrt-feed.sh OUT PKGDIR...
#   packaging/openwrt-feed.sh --keygen DIR       (a new key pair of each kind: DIR/usign.key, usign.pub, apk.key, apk.pem)
# Every .ipk and .apk file of the PKGDIRs (packaging/openwrt-build.sh, one directory per SDK) is copied into the flat
# directory OUT, and the indexes are written beside them:
#   Packages, Packages.gz, Packages.sig   the opkg index of every .ipk file (OpenWrt 24.10), the architectures of all
#                                         SDKs in one list (opkg takes the entries of its own architectures only),
#                                         signed with usign
#   packages.adb                          the apk v3 index of every .apk file (OpenWrt 25.12 and later), signed
#   titer-feed.pub, titer-feed.pem        the public keys (usign, apk) that the routers install
# OPENWRT_USIGN_KEY names the usign secret key file, OPENWRT_APK_KEY the apk private key (EC P-256, PEM). The secret
# keys are read on this host only, by packaging/feedsign.py (the Python standard library and the host's openssl):
# no container sees them. The OpenWrt SDK image (by the digest of packaging/openwrt/sdk.digests, without network)
# writes the unsigned apk index and checks both signatures with OpenWrt's own usign and apk, given the public keys
# alone. The image is not trusted with OUT: OUT is a new directory only this host writes; each container run gets a
# scratch directory of its own beside OUT (.openwrt-feed.XXXXXX, removed at the end) holding copies of the files it
# needs, read-only for the checks. Of the one writable run (apk mkndx), only packages.unsigned is taken, and
# feedsign.py reads it without following a link (a regular file of one link, at most 256 MiB) and writes
# packages.adb into OUT as a new file; anything else the image leaves there is never read. The public keys the secret keys have to belong to are FEED_USIGN_PUB and FEED_APK_PUB (default:
# packaging/openwrt/titer-feed.pub and titer-feed.pem); a secret key that is not the published one stops the
# script. OUT must not exist yet. An index is only made for packages of its kind: no .ipk file, no opkg index. OUT holds nothing else at the
# end: any other file stops the script.
# --keygen makes the keys with the same tools (usign: feedsign.py; apk: openssl ecparam), mode 0600 in a directory of
# mode 0700; the keys of the published feed were made so, and packaging/openwrt-test.sh makes throwaway keys this way.
# OPENWRT_FEED_SDK is the tag of packaging/openwrt/sdk.digests whose image is used (default x86-64-25.12.6).
# Exit 0: the feed (or the keys) made; 1: an existing OUT, a missing key, two different packages of one file name, no
# package, an unexpected file, a refused file of the image, or a failed index or signature check (named); 2: usage.
# (the $ of the commands given to the SDK image is the SDK shell's)
# shellcheck disable=SC2016
set -eu
cd "$(dirname "$0")/.."
die() { echo "openwrt-feed: $*" >&2; exit 1; }
[ $# -ge 2 ] || { echo "usage: packaging/openwrt-feed.sh OUT PKGDIR... | --keygen DIR" >&2; exit 2; }
if [ "$1" = --keygen ]; then
	[ $# = 2 ] || { echo "usage: packaging/openwrt-feed.sh --keygen DIR" >&2; exit 2; }
	python3 packaging/feedsign.py usign-keygen "$2" || die "the usign keys were not made"
	(umask 077 && openssl ecparam -name prime256v1 -genkey -noout -out "$2/apk.key" 2> /dev/null) || die "the apk key was not made"
	openssl ec -in "$2/apk.key" -pubout -out "$2/apk.pem" 2> /dev/null || die "the apk public key was not made"
	chmod 600 "$2/usign.key" "$2/usign.pub" "$2/apk.key" "$2/apk.pem"
	exit 0
fi
out=$1; shift
pub=${FEED_USIGN_PUB:-packaging/openwrt/titer-feed.pub}
pem=${FEED_APK_PUB:-packaging/openwrt/titer-feed.pem}
tag=${OPENWRT_FEED_SDK:-x86-64-25.12.6}
digest=$(awk -v t="$tag" '$1 == t { print $2 }' packaging/openwrt/sdk.digests)
echo "$digest" | grep -q -x 'sha256:[0-9a-f]\{64\}' || die "no digest of $tag in packaging/openwrt/sdk.digests"
img=openwrt/sdk@$digest
[ ! -e "$out" ] && [ ! -L "$out" ] || die "$out exists (the feed is made in a new directory)"
mkdir -m 0755 "$out" || die "$out could not be made"
n_ipk=0 n_apk=0
for d; do
	for f in "$d"/*.ipk "$d"/*.apk; do
		[ -f "$f" ] || continue
		name=$(basename "$f")
		case $name in *[!A-Za-z0-9._+-]*) die "a package file name of other characters: $name" ;; esac
		if [ -e "$out/$name" ]; then
			cmp -s "$f" "$out/$name" || die "two different packages named $name"
			continue
		fi
		cp "$f" "$out/$name"
		case $name in *.ipk) n_ipk=$((n_ipk + 1)) ;; *) n_apk=$((n_apk + 1)) ;; esac
	done
done
[ $((n_ipk + n_apk)) -gt 0 ] || die "no .ipk or .apk file in $*"
out=$(realpath "$out")
scratch=$(mktemp -d "$(dirname "$out")/.openwrt-feed.XXXXXX") || die "no scratch directory beside $out"
trap 'rm -rf "$scratch"' EXIT
trap 'exit 1' HUP INT TERM
# sdk NAME MODE CMD FILE...: the SDK image as the caller, without network, with a new scratch directory holding copies
# of the FILEs of OUT at /feed (MODE ro or rw), never OUT itself
sdk() {
	w=$scratch/$1 m=$2 c=$3
	shift 3
	mkdir "$w"
	for f; do cp "$out/$f" "$w/$f"; done
	docker run --rm --user "$(id -u):$(id -g)" --network none -v "$w:/feed:$m" "$img" sh -ec "$c"
}

if [ $n_ipk -gt 0 ]; then
	[ -n "${OPENWRT_USIGN_KEY:-}" ] && [ -f "$OPENWRT_USIGN_KEY" ] || die "OPENWRT_USIGN_KEY names no file"
	[ -f "$pub" ] || die "no usign public key $pub"
	cp "$pub" "$out/titer-feed.pub"
	# as package/Makefile of OpenWrt's build system: the index without the fields opkg does not use, the padding that
	# avoids the SHA-512 defect of OpenWrt's usign at the two lengths it hits, gzip without a name or time
	python3 packaging/feedsign.py ipk-index "$out" > "$out/Packages.all" || die "the opkg index was not made"
	grep -vE '^(Maintainer|LicenseFiles|Source|SourceName|Require|SourceDateEpoch):' "$out/Packages.all" > "$out/Packages"
	rm -f "$out/Packages.all"
	case "$(((64 + $(wc -c < "$out/Packages")) % 128))" in 110|111) printf '\n\n' >> "$out/Packages" ;; esac
	gzip -9nc "$out/Packages" > "$out/Packages.gz"
	python3 packaging/feedsign.py usign-sign "$OPENWRT_USIGN_KEY" "$out/Packages" "$out/Packages.sig" || die "the opkg index was not signed"
	python3 packaging/feedsign.py usign-verify "$pub" "$out/Packages" "$out/Packages.sig" \
		|| die "the signature of the opkg index does not verify with $pub"
	sdk usign ro '"$PWD/staging_dir/host/bin/usign" -V -q -m /feed/Packages -x /feed/Packages.sig -p /feed/titer-feed.pub' \
		Packages Packages.sig titer-feed.pub || die "OpenWrt's usign does not verify the opkg index with $pub"
	[ "$(grep -c '^Package: ' "$out/Packages")" = $n_ipk ] || die "the opkg index does not list the $n_ipk .ipk files"
fi

if [ $n_apk -gt 0 ]; then
	[ -n "${OPENWRT_APK_KEY:-}" ] && [ -f "$OPENWRT_APK_KEY" ] || die "OPENWRT_APK_KEY names no file"
	[ -f "$pem" ] || die "no apk public key $pem"
	cp "$pem" "$out/titer-feed.pem"
	# shellcheck disable=SC2046
	sdk mkndx rw '"$PWD/staging_dir/host/bin/apk" mkndx --allow-untrusted --compression none --output /feed/packages.unsigned /feed/*.apk' \
		$(cd "$out" && ls -- *.apk) > /dev/null || die "the apk index was not made"
	python3 packaging/feedsign.py apk-sign "$OPENWRT_APK_KEY" "$scratch/mkndx/packages.unsigned" "$out/packages.adb" \
		|| die "the apk index was not signed"
	# trusted: the public key alone (without --allow-untrusted, a signature by another key fails)
	sdk apkverify ro 'mkdir /tmp/keys && cp /feed/titer-feed.pem /tmp/keys/ && "$PWD/staging_dir/host/bin/apk" --keys-dir /tmp/keys verify /feed/packages.adb' \
		packages.adb titer-feed.pem > /dev/null || die "OpenWrt's apk does not verify the apk index with $pem"
fi
# nothing in OUT but the packages, the indexes and the public keys, each a regular file
for f in "$out"/* "$out"/.[!.]*; do
	[ -e "$f" ] || [ -L "$f" ] || continue
	case $(basename "$f") in
	*.ipk | *.apk | Packages | Packages.gz | Packages.sig | packages.adb | titer-feed.pub | titer-feed.pem)
		[ -f "$f" ] && [ ! -L "$f" ] || die "not a regular file: $f" ;;
	*) die "an unexpected file in the feed: $f" ;;
	esac
done
(cd "$out" && ls -l)
