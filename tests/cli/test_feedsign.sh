#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
# packaging/feedsign.py, the signer of the OpenWrt feed (packaging/openwrt-feed.sh), on scratch keys and files:
# - usign-keygen writes a secret key of mode 0600 whose checksum and fingerprint fit its public key; usign-sign
#   signs, usign-verify accepts the signature and refuses it for a changed message and for another key's public key;
#   a secret key with a broken checksum is refused;
# - ipk-index lists each .ipk of a directory with Filename, Size and SHA256sum before Description;
# - apk-sign refuses a compressed index and one signed already;
# - a symbolic link (or a hard link) where feedsign.py reads an index, and an existing file or link where it writes
#   one, are refused, the files they lead to untouched; packaging/openwrt-feed.sh with a stand-in docker that plants
#   such links in the directory of its writable run (a hostile SDK image) stops, the host's files untouched, and an
#   OUT that exists already is refused;
# - with Docker and the SDK image of packaging/openwrt/sdk.digests present (it is not pulled here): OpenWrt's usign
#   verifies the signature of feedsign.py, and OpenWrt's apk verifies an index of a package it made, signed by
#   feedsign.py, with the public key alone, and refuses it with another key; no secret key is given to the container.
# Exit 77 without python3 or an openssl with `pkeyutl -rawin` (OpenSSL 3; eopenssl35 on OpenBSD).
# proves: F-OPENWRT-FEED
command -v python3 > /dev/null 2>&1 && command -v openssl > /dev/null 2>&1 || exit 77
top=$(cd "$(dirname "$0")/../.." && pwd)
fs="python3 $top/packaging/feedsign.py"
tmp=$(mktemp -d "${TITER_TEST_TMP:-/tmp}/titer-feedsign.XXXXXX") || exit 1
trap 'rm -rf "$tmp"' EXIT
fail=0
# the signer needs an openssl that knows `pkeyutl -rawin` (OpenSSL 3, not LibreSSL, the system's openssl on OpenBSD):
# the system's, else eopenssl35 of the OpenBSD package, put first in PATH under the name openssl; none: skip
mkdir -p "$tmp/ossl"
for o in openssl eopenssl35; do
    command -v "$o" > /dev/null 2>&1 || continue
    "$o" pkeyutl -help 2>&1 | grep -q -- -rawin || continue
    [ "$o" = openssl ] || ln -s "$(command -v "$o")" "$tmp/ossl/openssl"
    found=$o; break
done
[ -n "${found:-}" ] || { echo "skip: no openssl with pkeyutl -rawin (OpenSSL 3; on OpenBSD the package eopenssl35)"; exit 77; }
PATH=$tmp/ossl:$PATH
ok() { echo "ok   $*"; }
no() { echo "FAIL $*"; fail=1; }

$fs usign-keygen "$tmp/k1" && $fs usign-keygen "$tmp/k2" || { echo "FAIL usign-keygen"; exit 1; }
[ "$(ls -l "$tmp/k1/usign.key" | cut -c1-10)" = -rw------- ] && [ "$($fs usign-fingerprint "$tmp/k1/usign.key")" = "$($fs usign-fingerprint "$tmp/k1/usign.pub")" ] \
    && ok "usign-keygen: a secret key of mode 0600 with the fingerprint of its public key" || no "usign-keygen: mode or fingerprint"
printf 'Package: x\nVersion: 1\n' > "$tmp/msg"
$fs usign-sign "$tmp/k1/usign.key" "$tmp/msg" "$tmp/msg.sig" && $fs usign-verify "$tmp/k1/usign.pub" "$tmp/msg" "$tmp/msg.sig" \
    && ok "usign: a signature that verifies" || no "usign: sign and verify"
printf 'Package: x\nVersion: 2\n' > "$tmp/msg2"
! $fs usign-verify "$tmp/k1/usign.pub" "$tmp/msg2" "$tmp/msg.sig" 2> /dev/null && ok "usign: a changed message is refused" || no "usign: a changed message verified"
! $fs usign-verify "$tmp/k2/usign.pub" "$tmp/msg" "$tmp/msg.sig" 2> /dev/null && ok "usign: another key's public key is refused" || no "usign: another key verified"
# the checksum of the secret key (bytes 24-31 of the body) broken
python3 -I - "$tmp/k1/usign.key" "$tmp/bad.key" << 'PY'
import base64, sys
l = open(sys.argv[1]).read().split("\n"); b = bytearray(base64.b64decode(l[1])); b[24] ^= 1
open(sys.argv[2], "w").write(l[0] + "\n" + base64.b64encode(bytes(b)).decode() + "\n")
PY
! $fs usign-sign "$tmp/bad.key" "$tmp/msg" "$tmp/x.sig" 2> "$tmp/err" && grep -q checksum "$tmp/err" \
    && ok "usign: a secret key with a broken checksum is refused" || no "usign: a broken key signed"

# an .ipk as OpenWrt's SDK writes it: a gzip tar of debian-binary, control.tar.gz and data.tar.gz
mkdir -p "$tmp/ipk/c" "$tmp/feed"
printf 'Package: demo\nVersion: 1.0-r1\nArchitecture: x86_64\nDescription: demo\n' > "$tmp/ipk/c/control"
(cd "$tmp/ipk/c" && tar -czf ../control.tar.gz ./control) && echo 2.0 > "$tmp/ipk/debian-binary" && mkdir "$tmp/ipk/d" && (cd "$tmp/ipk/d" && tar -czf ../data.tar.gz .) \
    && (cd "$tmp/ipk" && tar -czf "$tmp/feed/demo_1.0-r1_x86_64.ipk" ./debian-binary ./data.tar.gz ./control.tar.gz)
$fs ipk-index "$tmp/feed" > "$tmp/Packages"
sum=$(python3 -I -c 'import hashlib, sys; print(hashlib.sha256(open(sys.argv[1], "rb").read()).hexdigest())' "$tmp/feed/demo_1.0-r1_x86_64.ipk")
size=$(($(wc -c < "$tmp/feed/demo_1.0-r1_x86_64.ipk")))
printf 'Package: demo\nVersion: 1.0-r1\nArchitecture: x86_64\nFilename: demo_1.0-r1_x86_64.ipk\nSize: %s\nSHA256sum: %s\nDescription: demo\n\n' "$size" "$sum" > "$tmp/want"
cmp -s "$tmp/Packages" "$tmp/want" && ok "ipk-index: Filename, Size and SHA256sum before Description" || no "ipk-index: $(diff "$tmp/want" "$tmp/Packages")"

printf 'ADBd\001\002' > "$tmp/c.adb"
openssl ecparam -name prime256v1 -genkey -noout -out "$tmp/apk.key" 2> /dev/null && openssl ec -in "$tmp/apk.key" -pubout -out "$tmp/apk.pem" 2> /dev/null
! $fs apk-sign "$tmp/apk.key" "$tmp/c.adb" "$tmp/o.adb" 2> "$tmp/err" && grep -q "not an uncompressed" "$tmp/err" \
    && ok "apk-sign: a compressed index is refused" || no "apk-sign: a compressed index taken"

# files of the image are untrusted: a symbolic link where an index is read or written is refused, never followed
# (the canaries stand for files of the host, a key or ~/.ssh/authorized_keys)
python3 -I -c 'import struct, sys; open(sys.argv[1], "wb").write(b"ADB.indx" + struct.pack("<I", 8) + b"\0" * 4)' "$tmp/canary.adb"
echo canary > "$tmp/canary2"
mkdir -p "$tmp/plant" && ln -s "$tmp/canary.adb" "$tmp/plant/packages.unsigned" && ln -s "$tmp/canary2" "$tmp/plant/packages.adb"
$fs apk-sign "$tmp/apk.key" "$tmp/canary.adb" "$tmp/plain.adb" 2> "$tmp/err" || no "apk-sign: the plain unsigned index: $(cat "$tmp/err")"
! $fs apk-sign "$tmp/apk.key" "$tmp/plant/packages.unsigned" "$tmp/link-in.adb" 2> "$tmp/err" && [ ! -e "$tmp/link-in.adb" ] \
    && grep -q "symbolic link" "$tmp/err" && ok "apk-sign: an index that is a symbolic link is refused" || no "apk-sign: read through a link"
! $fs apk-sign "$tmp/apk.key" "$tmp/canary.adb" "$tmp/plant/packages.adb" 2> /dev/null && [ "$(cat "$tmp/canary2")" = canary ] \
    && ok "apk-sign: an output that exists (a link) is refused, the file it leads to unchanged" || no "apk-sign: wrote through a link"
ln "$tmp/canary.adb" "$tmp/plant/hard.unsigned" 2> /dev/null && { ! $fs apk-sign "$tmp/apk.key" "$tmp/plant/hard.unsigned" "$tmp/hard.adb" 2> /dev/null \
    && ok "apk-sign: an index of two links (a hard link) is refused" || no "apk-sign: read a hard link"; }
ln -s "$tmp/canary2" "$tmp/plant/msg.sig"
! $fs usign-sign "$tmp/k1/usign.key" "$tmp/msg" "$tmp/plant/msg.sig" 2> /dev/null && [ "$(cat "$tmp/canary2")" = canary ] \
    && ok "usign-sign: a signature file that exists (a link) is refused" || no "usign-sign: wrote through a link"
# packaging/openwrt-feed.sh with a hostile image (a stand-in docker): the writable run plants packages.unsigned and
# packages.adb as links to the canaries in the directory it is given; every read-only run (a check) succeeds
mkdir -p "$tmp/bin" "$tmp/pk" && printf 'apk\n' > "$tmp/pk/titer-1.0.0-r1.apk"
cat > "$tmp/bin/docker" << 'SH'
#!/bin/sh
# the stand-in image: the directory of -v SRC:/feed[:MODE]; links planted when the command is apk mkndx
for a; do case $a in *:/feed | *:/feed:rw) d=${a%%:/feed*} ;; *:/feed:ro) d= ;; esac; done
case "$*" in *mkndx*) [ -n "$d" ] && { ln -s "$CANARY" "$d/packages.unsigned"; ln -s "$CANARY2" "$d/packages.adb"; } ;; esac
exit 0
SH
chmod +x "$tmp/bin/docker"
"$top/packaging/openwrt-feed.sh" --keygen "$tmp/fk" > /dev/null 2>&1 || no "openwrt-feed.sh --keygen"
PATH=$tmp/bin:$PATH CANARY=$tmp/canary.adb CANARY2=$tmp/canary2 FEED_APK_PUB=$tmp/fk/apk.pem OPENWRT_APK_KEY=$tmp/fk/apk.key \
    "$top/packaging/openwrt-feed.sh" "$tmp/hostile" "$tmp/pk" > "$tmp/err" 2>&1
rc=$?
[ $rc = 1 ] && [ "$(cat "$tmp/canary2")" = canary ] && [ ! -e "$tmp/hostile/packages.adb" ] && grep -q "symbolic link" "$tmp/err" \
    && ! [ -e "$(set -- "$tmp"/.openwrt-feed.*; echo "$1")" ] \
    && ok "openwrt-feed.sh: links the image plants are refused, the host's files untouched, the scratch directory removed" \
    || no "openwrt-feed.sh with a hostile image: rc $rc, canary2 $(cat "$tmp/canary2"), $(ls -A "$tmp/hostile" | tr '\n' ' '): $(tail -3 "$tmp/err")"
mkdir "$tmp/exists"
! PATH=$tmp/bin:$PATH FEED_APK_PUB=$tmp/fk/apk.pem OPENWRT_APK_KEY=$tmp/fk/apk.key "$top/packaging/openwrt-feed.sh" "$tmp/exists" "$tmp/pk" > "$tmp/err" 2>&1 \
    && grep -q "exists (the feed is made in a new directory)" "$tmp/err" && ok "openwrt-feed.sh: an OUT that exists already is refused" || no "openwrt-feed.sh took an existing OUT"

digest=$(awk '$1 == "x86-64-25.12.6" { print $2 }' "$top/packaging/openwrt/sdk.digests")
img=openwrt/sdk@$digest
if command -v docker > /dev/null 2>&1 && docker image inspect "$img" > /dev/null 2>&1; then
    run() { docker run --rm --user "$(id -u):$(id -g)" --network none -v "$tmp/feed:/feed" "$img" sh -ec "$1"; }
    cp "$tmp/msg" "$tmp/msg.sig" "$tmp/k1/usign.pub" "$tmp/feed/" && cp "$tmp/k2/usign.pub" "$tmp/feed/other.pub"
    run '"$PWD/staging_dir/host/bin/usign" -V -q -m /feed/msg -x /feed/msg.sig -p /feed/usign.pub' \
        && ok "OpenWrt's usign verifies the signature of feedsign.py" || no "OpenWrt's usign refused the signature"
    ! run '"$PWD/staging_dir/host/bin/usign" -V -q -m /feed/msg -x /feed/msg.sig -p /feed/other.pub' 2> /dev/null \
        && ok "... and refuses it with another public key" || no "OpenWrt's usign took another key"
    run 'A=$PWD/staging_dir/host/bin/apk; cd /tmp && mkdir -p f/usr && echo x > f/usr/a
        $A mkpkg --info name:demo --info version:1.0-r0 --info arch:x86_64 --info description:demo --files f --output /feed/demo.apk
        $A mkndx --allow-untrusted --compression none --output /feed/i.unsigned /feed/demo.apk' > /dev/null
    $fs apk-sign "$tmp/apk.key" "$tmp/feed/i.unsigned" "$tmp/feed/i.adb" && cp "$tmp/apk.pem" "$tmp/feed/"
    ! $fs apk-sign "$tmp/apk.key" "$tmp/feed/i.adb" "$tmp/feed/i2.adb" 2> /dev/null && ok "apk-sign: an index signed already is refused" \
        || no "apk-sign: signed a second time"
    run 'mkdir /tmp/k && cp /feed/apk.pem /tmp/k/ && "$PWD/staging_dir/host/bin/apk" --keys-dir /tmp/k verify /feed/i.adb' > /dev/null \
        && ok "OpenWrt's apk verifies the index signed by feedsign.py with the public key alone" || no "OpenWrt's apk refused the signed index"
    openssl ecparam -name prime256v1 -genkey -noout 2> /dev/null | openssl ec -pubout -out "$tmp/feed/other.pem" 2> /dev/null
    ! run 'mkdir /tmp/k && cp /feed/other.pem /tmp/k/ && "$PWD/staging_dir/host/bin/apk" --keys-dir /tmp/k verify /feed/i.adb' > /dev/null 2>&1 \
        && ok "... and refuses it with another key" || no "OpenWrt's apk took another key"
else
    echo "skip: OpenWrt's usign and apk (no Docker or no image $img)"
fi
[ $fail = 0 ] && echo "test_feedsign: all passed"
exit $fail
