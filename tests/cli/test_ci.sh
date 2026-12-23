#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
# The workflows of .github/workflows and the scripts they run (.github/scripts), on scratch files:
# - tests/workflows_check.py passes on the workflows of this tree, and names each planted fault of a copy: an
#   action by a tag, a checkout that keeps its credentials, a workflow whose token writes, the trigger
#   pull_request_target, an expression inside a script, a secret outside the environment "release", a job without
#   a time limit;
# - version.sh prints the version of a tree whose files agree and takes its tag vVERSION; a tag of another
#   version, a tag without the v, a spec, an APKBUILD, an OpenWrt Makefile or a debian/changelog of another version
#   and a changelog without the version's section are refused, each named; the version files of this tree agree;
# - notes.sh prints the section of one version without its neighbours, and refuses a version without a section;
# - pick.sh takes the packages of the architecture asked for, the packages without an architecture only with
#   keep, names the apk files by their architecture and leaves out the second release and the key of the build;
#   a build of another architecture is refused;
# - assets.sh gathers the files of several jobs once each, writes SHA256SUMS that sha256sum -c accepts, refuses two
#   different files of one name, and with --sums writes the list again with a file added later, itself apart; the
#   ~ of a snapshot version is published as -, a name with another character is refused;
# - snapshot.sh gives debian/changelog, the spec, the APKBUILD and the OpenWrt Makefile of this tree's version files
#   the snapshot version of a commit and keeps src/titer.h; each version sorts below the release (dpkg, rpm, apk
#   where they are installed; the OpenWrt package by its PKG_RELEASE 0 below the tree's); a tree that has one already, an APKBUILD without the line it rewrites, a date or an id of another
#   form are refused;
# - the OpenWrt SDKs of the matrix of packages.yml are the Makefile's OPENWRT_SDKS; each has its image digest in
#   packaging/openwrt/sdk.digests, packaging/openwrt-build.sh and openwrt-feed.sh run images by digest only (the feed's
#   image with a scratch directory, never OUT), and the feed's secret keys are read by feedsign.py on the host only
#   (no container run sees them, in the script or in the step of release.yml that holds the secrets); each of six
#   planted breaches is found;
# - the table "Getting the packages" of docs/INSTALL.md names the kinds, images and architectures of the matrix of
#   packages.yml, and for each kind the files pick.sh takes from what a build of each architecture leaves, no more;
# - sbom.py writes an SPDX 2.3 document with the version, the licence, the components of the notices that titer
#   contains (none of the static binaries), every file with its SHA-256 (the list of checksums, its signature and
#   an SPDX document apart), and the same bytes on a second run;
# - key.sh (with gpg): the export of the signing subkey alone is taken and signs; the same key under another
#   expected fingerprint, the export with the secret primary key, a key without a signing subkey and an empty
#   variable are refused;
# - ppa.sh refuses a series that is no lower-case name; with debuild, the source package of a series carries the
#   version VERSION~SERIESn in its .changes and .dsc;
# - .copr/Makefile (with rpmbuild): make srpm in a copy of the tree writes the source RPM into outdir.
# Exit 77 without python3 or PyYAML.
# proves: F-CI F-RELEASE
command -v python3 > /dev/null 2>&1 && python3 -c 'import yaml' 2> /dev/null || exit 77
top=$(cd "$(dirname "$0")/../.." && pwd)
sc=$top/.github/scripts
tmp=$(mktemp -d) || exit 1
# the gpg homes in a short directory of their own: gpg-agent's sockets are in the home where there is no /run/user
# (FreeBSD), and a unix socket path holds 103 bytes there, less than $tmp's path in a deep tree (tests/mutate.py)
gh=$(mktemp -d /tmp/tci-gpg.XXXXXX) || exit 1
trap 'gpgconf --homedir "$gh/gpg" --kill all 2> /dev/null; rm -rf "$tmp" "$gh"' EXIT
fail=0
ok() { echo "ok   $*"; }
no() { echo "FAIL $*"; fail=1; }
# sed -i of GNU and BSD sed differ (BSD takes the next word as the suffix): an in-place edit both accept, the
# file's mode kept
sedi() { sed "$1" "$2" > "$2.sedi" && cat "$2.sedi" > "$2" && rm -f "$2.sedi"; }

# ---- the rules of the workflows
python3 "$top/tests/workflows_check.py" "$top" > "$tmp/wf.out" 2>&1 && ok "workflows: the rules hold in this tree" \
    || no "workflows of this tree: $(cat "$tmp/wf.out")"
plant() {   # plant NAME FILE SED-EXPRESSION WORDS-OF-THE-FAULT
    rm -rf "$tmp/wf" && mkdir -p "$tmp/wf/.github" && cp -r "$top/.github/workflows" "$tmp/wf/.github/" || exit 1
    sedi "$3" "$tmp/wf/.github/workflows/$2"
    if cmp -s "$tmp/wf/.github/workflows/$2" "$top/.github/workflows/$2"; then no "workflows: $1 was not planted in $2"; return; fi
    python3 "$top/tests/workflows_check.py" "$tmp/wf" > "$tmp/wf.out" 2>&1
    [ $? = 1 ] && grep -q "^$2: .*$4" "$tmp/wf.out" && ok "workflows: $1 is found" || no "workflows: $1 not found: $(cat "$tmp/wf.out")"
}
plant "an action by a tag" ci.yml 's|actions/checkout@[0-9a-f]\{40\}|actions/checkout@v7|' "not pinned"
plant "a checkout that keeps its credentials" packages.yml 's/persist-credentials: false/persist-credentials: true/' "persist-credentials"
plant "a workflow whose token writes" ci.yml 's/^  contents: read$/  contents: write/' "permissions of the workflow"
plant "the trigger pull_request_target" ci.yml 's/^  pull_request:$/  pull_request_target:/' "pull_request_target"
plant "an expression inside a script" ci.yml 's|^          "\$CC" --version$|          echo "${{ github.head_ref }}"|' "expression inside the script"
plant "a secret outside the environment" release.yml '/^    environment: release$/d' "secret is read outside"
plant "a second job of the environment release" release.yml '/^  version:$/a\
\    environment: release' "more than one job of the environment"
plant "a job without a time limit" latest.yml '/^    timeout-minutes:/d' "no timeout-minutes"

# ---- version.sh
tree() {    # a tree of version $1 in $tmp/v
    rm -rf "$tmp/v" && mkdir -p "$tmp/v/src" "$tmp/v/packaging/alpine" "$tmp/v/packaging/openwrt/net/titer" "$tmp/v/debian" || exit 1
    echo "#define TITER_VERSION \"$1\"" > "$tmp/v/src/titer.h"
    printf 'Name: titer\nVersion:        %s\nRelease: 1\n' "$1" > "$tmp/v/packaging/titer.spec"
    printf 'pkgname=titer\npkgver=%s\npkgrel=0\n' "$1" > "$tmp/v/packaging/alpine/APKBUILD"
    printf 'PKG_NAME:=titer\nPKG_VERSION:=%s\nPKG_RELEASE:=1\n' "$1" > "$tmp/v/packaging/openwrt/net/titer/Makefile"
    printf 'titer (%s) unstable; urgency=medium\n\n  * x\n\n -- A B <a@b.example>  Tue, 17 Nov 2026 10:00:00 +0400\n' "$1" > "$tmp/v/debian/changelog"
    printf '# Changelog\n\n## %s\n\n- second\n\n## 2.3.3\n\n- first\n' "$1" > "$tmp/v/CHANGELOG.md"
}
ver() { (cd "$tmp/v" && sh "$sc/version.sh" "$@" 2> "$tmp/err"); }
tree 2.3.4
[ "$(ver)" = 2.3.4 ] && [ "$(ver v2.3.4)" = 2.3.4 ] && ok "version: a tree that agrees prints its version, with its tag too" \
    || no "version of a tree that agrees: $(cat "$tmp/err")"
refused() {     # refused WHAT WORDS [TAG]
    out=$(ver ${3:+"$3"}); r=$?
    [ $r = 1 ] && [ -z "$out" ] && grep -q "$2" "$tmp/err" && ok "version: $1 is refused" || no "version: $1: status $r, $(cat "$tmp/err")"
}
refused "the tag of another version" "the tag is v2.3.5" v2.3.5
refused "a tag without the v" "not vX.Y.Z" 2.3.4
refused "a tag with a suffix" "not vX.Y.Z" v2.3.4-rc1
sedi 's/^Version:.*/Version: 2.3.5/' "$tmp/v/packaging/titer.spec"; refused "a spec of another version" "titer.spec has Version 2.3.5"
tree 2.3.4; sedi 's/^pkgver=.*/pkgver=2.3/' "$tmp/v/packaging/alpine/APKBUILD"; refused "an APKBUILD of another version" "APKBUILD has pkgver 2.3"
tree 2.3.4; sedi 's/^PKG_VERSION:=.*/PKG_VERSION:=2.3.5/' "$tmp/v/packaging/openwrt/net/titer/Makefile"
refused "an OpenWrt Makefile of another version" "Makefile has PKG_VERSION 2.3.5"
tree 2.3.4; sedi '1s/2.3.4/2.3.40/' "$tmp/v/debian/changelog"; refused "a debian/changelog of another version" "debian/changelog starts with 2.3.40"
tree 2.3.4; sedi '1s/2.3.4/2.3.4-2/' "$tmp/v/debian/changelog"
[ "$(ver)" = 2.3.4 ] && ok "version: a package revision in debian/changelog is taken" || no "version with a package revision: $(cat "$tmp/err")"
tree 2.3.4; sedi 's/^## 2.3.4$/## Unreleased/' "$tmp/v/CHANGELOG.md"; refused "a changelog without the section" 'no section "## 2.3.4"'
# the version files of this tree (its changelog apart: a scratch one with the section)
tree 0; for f in src/titer.h packaging/titer.spec packaging/alpine/APKBUILD packaging/openwrt/net/titer/Makefile debian/changelog; do cp "$top/$f" "$tmp/v/$f"; done
real=$(sed -n 's/.*TITER_VERSION "\(.*\)"/\1/p' "$top/src/titer.h")
printf '## %s\n\n- x\n' "$real" > "$tmp/v/CHANGELOG.md"
[ -n "$real" ] && [ "$(ver)" = "$real" ] && ok "version: the version files of this tree agree ($real)" || no "version files of this tree: $(cat "$tmp/err")"

# ---- notes.sh
tree 2.3.4
[ "$(sh "$sc/notes.sh" 2.3.4 "$tmp/v/CHANGELOG.md")" = "- second" ] && [ "$(sh "$sc/notes.sh" 2.3.3 "$tmp/v/CHANGELOG.md")" = "- first" ] \
    && ok "notes: the section of one version, without its neighbours" || no "notes of a version"
sh "$sc/notes.sh" 2.3 "$tmp/v/CHANGELOG.md" > "$tmp/out" 2> "$tmp/err"
[ $? = 1 ] && [ ! -s "$tmp/out" ] && grep -q 'no text under "## 2.3"' "$tmp/err" && ok "notes: a version without a section is refused" \
    || no "notes of a missing version: $(cat "$tmp/out" "$tmp/err")"

# ---- pick.sh
b=$tmp/built; mkdir -p "$b/deb" "$b/rpm" "$b/apk"
for f in titer_1.0.0_arm64.deb titer-dbgsym_1.0.0_arm64.deb titer-doc_1.0.0_all.deb titer-monitoring_1.0.0_all.deb; do echo "$f" > "$b/deb/$f"; done
for f in titer-1.0.0-1.fc45.aarch64.rpm titer-debuginfo-1.0.0-1.fc45.aarch64.rpm titer-debugsource-1.0.0-1.fc45.aarch64.rpm \
         titer-monitoring-1.0.0-1.fc45.noarch.rpm; do echo "$f" > "$b/rpm/$f"; done
for f in titer-1.0.0-r0.apk titer-1.0.0-r1.apk titer-doc-1.0.0-r0.apk titer-openrc-1.0.0-r0.apk titer-monitoring-1.0.0-r0.apk \
         titer-monitoring-1.0.0-r1.apk build-0001.rsa.pub; do echo "$f" > "$b/apk/$f"; done
names() { (cd "$1" && LC_ALL=C ls | tr '\n' ' '); }
sh "$sc/pick.sh" deb arm64 drop "$b/deb" "$tmp/p1" > /dev/null && sh "$sc/pick.sh" deb arm64 keep "$b/deb" "$tmp/p2" > /dev/null
[ "$(names "$tmp/p1")" = "titer-dbgsym_1.0.0_arm64.deb titer_1.0.0_arm64.deb " ] \
    && [ "$(names "$tmp/p2")" = "titer-dbgsym_1.0.0_arm64.deb titer-doc_1.0.0_all.deb titer-monitoring_1.0.0_all.deb titer_1.0.0_arm64.deb " ] \
    && ok "pick: the deb of the architecture, the packages without one only with keep" || no "pick deb: $(names "$tmp/p1")/ $(names "$tmp/p2")"
sh "$sc/pick.sh" rpm aarch64 drop "$b/rpm" "$tmp/p3" > /dev/null
[ "$(names "$tmp/p3")" = "titer-1.0.0-1.fc45.aarch64.rpm titer-debuginfo-1.0.0-1.fc45.aarch64.rpm titer-debugsource-1.0.0-1.fc45.aarch64.rpm " ] \
    && ok "pick: the rpm with its debug packages" || no "pick rpm: $(names "$tmp/p3")"
sh "$sc/pick.sh" apk x86_64 keep "$b/apk" "$tmp/p4" > /dev/null
[ "$(names "$tmp/p4")" = "titer-1.0.0-r0.x86_64.apk titer-doc-1.0.0-r0.x86_64.apk titer-monitoring-1.0.0-r0.noarch.apk titer-openrc-1.0.0-r0.x86_64.apk " ] \
    && ok "pick: the apk files named by their architecture, the second release and the key left out" || no "pick apk: $(names "$tmp/p4")"
sh "$sc/pick.sh" deb amd64 keep "$b/deb" "$tmp/p5" > /dev/null 2> "$tmp/err"
[ $? = 1 ] && grep -q "no titer package of amd64" "$tmp/err" && ok "pick: a build of another architecture is refused" || no "pick of another architecture: $(cat "$tmp/err")"

# ---- assets.sh
a=$tmp/art; mkdir -p "$a/deb-amd64" "$a/deb-arm64" "$a/source"
echo one > "$a/deb-amd64/titer_1.0.0_amd64.deb"; echo doc > "$a/deb-amd64/titer-doc_1.0.0_all.deb"
echo two > "$a/deb-arm64/titer_1.0.0_arm64.deb"; echo doc > "$a/deb-arm64/titer-doc_1.0.0_all.deb"
echo src > "$a/source/titer-1.0.0.tar.gz"
sh "$sc/assets.sh" "$a" "$tmp/rel" > /dev/null 2> "$tmp/err" && (cd "$tmp/rel" && sha256sum -c --quiet --strict SHA256SUMS) \
    && [ "$(names "$tmp/rel")" = "SHA256SUMS titer-1.0.0.tar.gz titer-doc_1.0.0_all.deb titer_1.0.0_amd64.deb titer_1.0.0_arm64.deb " ] \
    && [ "$(wc -l < "$tmp/rel/SHA256SUMS")" -eq 4 ] && ok "assets: the files of every job once, SHA256SUMS over them" \
    || no "assets: $(names "$tmp/rel") $(cat "$tmp/err")"
echo later > "$tmp/rel/titer-1.0.0.spdx.json"; echo sig > "$tmp/rel/SHA256SUMS.asc"
sh "$sc/assets.sh" --sums "$tmp/rel" && (cd "$tmp/rel" && sha256sum -c --quiet --strict SHA256SUMS) \
    && [ "$(wc -l < "$tmp/rel/SHA256SUMS")" -eq 5 ] && grep -q ' titer-1.0.0.spdx.json$' "$tmp/rel/SHA256SUMS" \
    && ! grep -q SHA256SUMS "$tmp/rel/SHA256SUMS" && ok "assets: --sums takes a file added later, the list and its signature apart" \
    || no "assets --sums: $(cat "$tmp/rel/SHA256SUMS")"
echo other > "$a/deb-arm64/titer-doc_1.0.0_all.deb"
sh "$sc/assets.sh" "$a" "$tmp/rel2" > /dev/null 2> "$tmp/err"
[ $? = 1 ] && grep -q "two different files named titer-doc_1.0.0_all.deb" "$tmp/err" && ok "assets: two different files of one name are refused" \
    || no "assets with a clash: $(cat "$tmp/err")"
echo doc > "$a/deb-arm64/titer-doc_1.0.0_all.deb"
mkdir -p "$a/snap"; echo deb > "$a/snap/titer_1.0.0~git20261201.0123456_amd64.deb"
sh "$sc/assets.sh" "$a" "$tmp/rel3" > /dev/null 2> "$tmp/err"
[ -f "$tmp/rel3/titer_1.0.0-git20261201.0123456_amd64.deb" ] && grep -q ' titer_1.0.0-git20261201.0123456_amd64.deb$' "$tmp/rel3/SHA256SUMS" \
    && ok "assets: the ~ of a snapshot version is published as -" || no "assets with a ~: $(names "$tmp/rel3") $(cat "$tmp/err")"
rm -rf "$a/snap"; mkdir -p "$a/odd"; echo x > "$a/odd/titer_1.0.0+x_amd64.deb"
sh "$sc/assets.sh" "$a" "$tmp/rel4" > /dev/null 2> "$tmp/err"
[ $? = 1 ] && grep -q "other characters" "$tmp/err" && ok "assets: a name of another character is refused" || no "assets with a +: $(cat "$tmp/err")"
rm -rf "$a/odd"

# ---- snapshot.sh
tree 0; for f in src/titer.h packaging/titer.spec packaging/alpine/APKBUILD packaging/openwrt/net/titer/Makefile debian/changelog; do cp "$top/$f" "$tmp/v/$f"; done
printf '## %s\n\n- x\n' "$real" > "$tmp/v/CHANGELOG.md"; mkdir -p "$tmp/v/.github"; cp -r "$sc" "$tmp/v/.github/"
snap() { (cd "$tmp/v" && sh .github/scripts/snapshot.sh "$@" 2> "$tmp/err"); }
out=$(snap 20261201 0123456789abcdef0123456789abcdef01234567)
want=$(printf 'deb %s~git20261201.0123456\nrpm %s-0.20261201git0123456\napk %s_pre20261201-r0\nopenwrt %s-r0' "$real" "$real" "$real" "$real")
[ "$out" = "$want" ] \
    && [ "$(sed -n '1s/^titer (\([^)]*\)).*/\1/p' "$tmp/v/debian/changelog")" = "$real~git20261201.0123456" ] \
    && grep -q -x 'Release:[[:space:]]*0\.20261201git0123456%{?dist}' "$tmp/v/packaging/titer.spec" \
    && [ "$(sed -n '/^%changelog/,$p' "$tmp/v/packaging/titer.spec" | grep -m1 '^\* ' | sed 's/.* - //')" = "$real-0.20261201git0123456" ] \
    && grep -q -x "pkgver=${real}_pre20261201" "$tmp/v/packaging/alpine/APKBUILD" \
    && grep -q -x "source=\"\$pkgname-$real.tar.gz\"" "$tmp/v/packaging/alpine/APKBUILD" \
    && grep -q -x "builddir=\"\$srcdir/\$pkgname-$real\"" "$tmp/v/packaging/alpine/APKBUILD" \
    && grep -q "TITER_VERSION \"$real\"" "$tmp/v/src/titer.h" \
    && grep -q -x 'PKG_RELEASE:=0' "$tmp/v/packaging/openwrt/net/titer/Makefile" \
    && grep -q -x "PKG_VERSION:=$real" "$tmp/v/packaging/openwrt/net/titer/Makefile" \
    && ok "snapshot: the versions of the commit in debian/changelog, the spec, the APKBUILD and the OpenWrt Makefile, titer.h kept" \
    || no "snapshot: $out $(cat "$tmp/err")"
# each snapshot version sorts below the release, where the tools are there
if command -v dpkg > /dev/null 2>&1; then
    dpkg --compare-versions "$real~git20261201.0123456" lt "$real" && dpkg --compare-versions "$real~git20261201.0123456" lt "$real-1" \
        && ok "snapshot: the deb version sorts below the release (dpkg)" || no "snapshot: the deb version does not sort below $real"
else echo "skip snapshot deb order: no dpkg"; fi
if python3 -c 'import rpm' 2> /dev/null; then
    [ "$(python3 -c 'import rpm, sys; print(rpm.labelCompare(("0", sys.argv[1], sys.argv[2]), ("0", sys.argv[1], sys.argv[3])))' \
        "$real" 0.20261201git0123456.fc45 1.fc45)" = -1 ] \
        && ok "snapshot: the rpm version sorts below the release (rpm)" || no "snapshot: the rpm version does not sort below $real-1"
else echo "skip snapshot rpm order: no rpm module of python3"; fi
if command -v apk > /dev/null 2>&1; then
    [ "$(apk version -t "${real}_pre20261201-r0" "$real-r0")" = "<" ] && ok "snapshot: the apk version sorts below the release (apk)" \
        || no "snapshot: the apk version does not sort below $real-r0"
else echo "skip snapshot apk order: no apk"; fi
[ "$(grep -c '^PKG_RELEASE:=' "$top/packaging/openwrt/net/titer/Makefile")" = 1 ] && grep -q -x 'PKG_RELEASE:=[1-9][0-9]*' "$top/packaging/openwrt/net/titer/Makefile" \
    && ok "snapshot: the OpenWrt package of a release has a PKG_RELEASE above the snapshot's 0" || no "snapshot: the tree's PKG_RELEASE is not above 0"
out=$(snap 20261201 0123456); r=$?
[ $r = 1 ] && [ -z "$out" ] && grep -q "APKBUILD has pkgver" "$tmp/err" && ok "snapshot: a tree that has a snapshot version already is refused" \
    || no "snapshot a second time: status $r $(cat "$tmp/err")"
tree 0; for f in src/titer.h packaging/titer.spec packaging/alpine/APKBUILD packaging/openwrt/net/titer/Makefile debian/changelog; do cp "$top/$f" "$tmp/v/$f"; done
printf '## %s\n\n- x\n' "$real" > "$tmp/v/CHANGELOG.md"; mkdir -p "$tmp/v/.github"; cp -r "$sc" "$tmp/v/.github/"
sedi 's/^source="\$pkgname-\$pkgver.tar.gz"$/source="titer.tar.gz"/' "$tmp/v/packaging/alpine/APKBUILD"
out=$(snap 20261201 0123456); r=$?
[ $r = 1 ] && grep -q "APKBUILD was not changed as expected" "$tmp/err" && ok "snapshot: an APKBUILD without the source line it rewrites is refused" \
    || no "snapshot of another APKBUILD: status $r $(cat "$tmp/err")"
taken=
for bad in "2026121 0123456" "20261301 0123456" "20261201 012345" "20261201 0123456g"; do
    # shellcheck disable=SC2086
    snap $bad > /dev/null; r=$?
    [ $r = 2 ] || taken="$taken $bad:$r"
done
[ -z "$taken" ] && ok "snapshot: a date or an id of another form is refused" || no "snapshot: taken:$taken"

# ---- the OpenWrt SDKs of packages.yml are those of the Makefile's OPENWRT_SDKS
mk=$(sed -n 's/^OPENWRT_SDKS ?= //p' "$top/Makefile" | tr ' ' '\n' | LC_ALL=C sort | tr '\n' ' ')
wf=$(python3 -c 'import sys, yaml; print(" ".join(sorted(yaml.safe_load(open(sys.argv[1]))["jobs"]["openwrt"]["strategy"]["matrix"]["sdk"])))' \
    "$top/.github/workflows/packages.yml" 2> "$tmp/err")
[ -n "$mk" ] && [ "$mk" = "$wf " ] && ok "openwrt: the SDKs of packages.yml are the Makefile's OPENWRT_SDKS" \
    || no "openwrt SDKs: Makefile [$mk], packages.yml [$wf] $(cat "$tmp/err")"

# ---- the OpenWrt SDK images by digest, and the feed's secret keys never in a container
# pins DIR: the scripts of DIR keep the rules; prints each breach
pins() {
    d=$1 bad=
    for t in $(sed -n 's/^OPENWRT_SDKS ?= //p' "$top/Makefile"); do
        grep -q -x "$t sha256:[0-9a-f]\{64\}" "$d/packaging/openwrt/sdk.digests" || bad="$bad no-digest:$t"
    done
    for f in openwrt-build.sh openwrt-feed.sh; do
        grep -n 'openwrt/sdk:' "$d/packaging/$f" | grep -v '^[0-9]*:[[:space:]]*#' | grep -q . && bad="$bad tag-image:$f"
        grep -q 'openwrt/sdk@' "$d/packaging/$f" || bad="$bad no-digest-image:$f"
    done
    # the key variables: on no line that runs a container, and only read by feedsign.py or tested for a file
    grep -n 'OPENWRT_USIGN_KEY\|OPENWRT_APK_KEY' "$d/packaging/openwrt-feed.sh" | grep -v '^[0-9]*:#' \
        | grep -v 'feedsign\.py \(usign-sign\|apk-sign\) "\$OPENWRT_\(USIGN\|APK\)_KEY"' \
        | grep -v '\[ -n "\${OPENWRT_\(USIGN\|APK\)_KEY:-}" \] && \[ -f "\$OPENWRT_\(USIGN\|APK\)_KEY" \]' | grep -q . && bad="$bad key-use:openwrt-feed.sh"
    grep -n 'docker' "$d/packaging/openwrt-feed.sh" | grep -i 'key' | grep -v 'keys-dir\|/tmp/keys\|^[0-9]*:#' | grep -q . && bad="$bad key-in-docker:openwrt-feed.sh"
    # the image never gets OUT, which the host signer reads and writes: its only mount is a scratch directory
    grep -n 'docker run' "$d/packaging/openwrt-feed.sh" | grep -v '^[0-9]*:[[:space:]]*#' | grep -v -- '-v "$w:/feed:$m" "$img"' \
        | grep -q . && bad="$bad out-in-docker:openwrt-feed.sh"
    python3 -c 'import sys, yaml; j = yaml.safe_load(open(sys.argv[1]))["jobs"]["release"]
for st in j["steps"]:
    if "OPENWRT_USIGN_KEY" in str(st.get("env", "")) and "docker" in st.get("run", ""): sys.exit(1)' \
        "$d/.github/workflows/release.yml" || bad="$bad docker-with-secret:release.yml"
    echo "$bad"
}
r=$(pins "$top"); [ -z "$r" ] && ok "openwrt: the SDK images by digest, the feed's keys read on the host only" || no "openwrt pins:$r"
plantpin() {    # plantpin NAME FILE SED-EXPRESSION WORD
    rm -rf "$tmp/pin" && mkdir -p "$tmp/pin/packaging/openwrt" "$tmp/pin/.github/workflows" || exit 1
    cp "$top/packaging/openwrt-build.sh" "$top/packaging/openwrt-feed.sh" "$tmp/pin/packaging/"
    cp "$top/packaging/openwrt/sdk.digests" "$tmp/pin/packaging/openwrt/"; cp "$top/.github/workflows/release.yml" "$tmp/pin/.github/workflows/"
    sedi "$3" "$tmp/pin/$2"
    if cmp -s "$tmp/pin/$2" "$top/$2"; then no "openwrt pins: $1 was not planted"; return; fi
    case $(pins "$tmp/pin") in *"$4"*) ok "openwrt pins: $1 is found" ;; *) no "openwrt pins: $1 not found" ;; esac
}
plantpin "an SDK image by its tag (build)" packaging/openwrt-build.sh 's|"openwrt/sdk@$digest"|"openwrt/sdk:$tag"|' "tag-image:openwrt-build.sh"
plantpin "an SDK image by its tag (feed)" packaging/openwrt-feed.sh 's|^img=openwrt/sdk@$digest|img=openwrt/sdk:$tag|' "tag-image:openwrt-feed.sh"
plantpin "an SDK without its digest" packaging/openwrt/sdk.digests '/^x86-64-25.12.6 /d' "no-digest:x86-64-25.12.6"
plantpin "the usign key mounted into the SDK container" packaging/openwrt-feed.sh 's|--network none -v "$w:/feed:$m" "$img"|--network none -v "$w:/feed:$m" -v "$OPENWRT_USIGN_KEY:/key:ro" "$img"|' "key-use:openwrt-feed.sh"
plantpin "OUT mounted into the SDK container" packaging/openwrt-feed.sh 's|--network none -v "$w:/feed:$m" "$img"|--network none -v "$out:/feed" "$img"|' "out-in-docker:openwrt-feed.sh"
plantpin "a container run in the step that holds the secrets" .github/workflows/release.yml 's|OPENWRT_USIGN_KEY=$k/usign.key OPENWRT_APK_KEY=$k/apk.key packaging/openwrt-feed.sh|docker run --rm -v "$k:/k" debian:13 true; OPENWRT_USIGN_KEY=$k/usign.key OPENWRT_APK_KEY=$k/apk.key packaging/openwrt-feed.sh|' "docker-with-secret:release.yml"

# ---- the files of a release in docs/INSTALL.md against the workflows and pick.sh
python3 - "$top" "$sc/pick.sh" "$tmp/inst" > "$tmp/out" 2>&1 <<'PY' && ok "install: the release table of docs/INSTALL.md is what packages.yml and pick.sh publish" || no "install table: $(cat "$tmp/out")"
import os, re, subprocess, sys, yaml
top, pick, tmp = sys.argv[1:]
m = yaml.safe_load(open(os.path.join(top, ".github/workflows/packages.yml")))["jobs"]["package"]["strategy"]["matrix"]["include"]
text = open(os.path.join(top, "docs/INSTALL.md")).read()
h = text.index("| Kind | Built on | Architectures | Files |")
rows = {}
for line in text[h:].split("\n")[2:]:
    if not line.startswith("|"):
        break
    c = [x.strip() for x in line.strip("|").split("|")]
    rows[c[0]] = c
kinds = sorted({e["kind"] for e in m})
assert sorted(k for k in rows if k != "source") == kinds, f"the table has {sorted(rows)}, the matrix {kinds}"
# what a package build leaves (packaging/container-build.sh) for VERSION 1.0.0, Fedora 45
built = {"deb": ["titer_1.0.0_{a}.deb", "titer-dbgsym_1.0.0_{a}.deb", "titer-doc_1.0.0_all.deb", "titer-monitoring_1.0.0_all.deb",
                 "titer_1.0.0_{a}.buildinfo"],
         "rpm": ["titer-1.0.0-1.fc45.{a}.rpm", "titer-debuginfo-1.0.0-1.fc45.{a}.rpm", "titer-debugsource-1.0.0-1.fc45.{a}.rpm",
                 "titer-monitoring-1.0.0-1.fc45.noarch.rpm"],
         "apk": ["titer-1.0.0-r0.apk", "titer-1.0.0-r1.apk", "titer-doc-1.0.0-r0.apk", "titer-openrc-1.0.0-r0.apk",
                 "titer-monitoring-1.0.0-r0.apk", "titer-monitoring-1.0.0-r1.apk", "build-1.rsa.pub"]}
for k in kinds:
    es = [e for e in m if e["kind"] == k]
    c = rows[k]
    images = {e["image"] for e in es}
    assert re.findall(r"`([^`]+)`", c[1]) == sorted(images), f"{k}: built on {c[1]}, the matrix uses {sorted(images)}"
    arches = [e["arch"] for e in es]
    assert [a.strip() for a in c[2].split(",")] == arches, f"{k}: architectures {c[2]}, the matrix {arches}"
    got = set()
    for e in es:
        d = os.path.join(tmp, k + e["arch"], "in")
        os.makedirs(d)
        for n in built[k]:
            open(os.path.join(d, n.format(a=e["arch"])), "w").write(n)
        r = subprocess.run(["sh", pick, k, e["arch"], e["noarch"], d, os.path.join(tmp, k + e["arch"], "out")], capture_output=True, text=True)
        assert r.returncode == 0, r.stderr
        got |= set(os.listdir(os.path.join(tmp, k + e["arch"], "out")))
    want = {t.replace("VERSION", "1.0.0").replace("fcN", "fc45").replace("ARCH", a)
            for t in re.findall(r"`([^`]+)`", c[3]) for a in arches}
    assert got == want, f"{k}: pick.sh publishes {sorted(got - want)} beyond the table, the table names {sorted(want - got)} beyond pick.sh"
src = re.findall(r"`([^`]+)`", rows["source"][3])
assert src == ["titer-VERSION.tar.gz", "titer-VERSION-1.fcN.src.rpm"], src
wf = open(os.path.join(top, ".github/workflows/packages.yml")).read()
assert "make dist" in wf and "cp build/titer-*.tar.gz out/" in wf and "srpm" in wf, "the source job"
PY

# ---- sbom.py
s=$tmp/sbom; mkdir -p "$s/rel"; echo one > "$s/rel/titer_1.0.0_amd64.deb"; echo src > "$s/rel/titer-1.0.0.tar.gz"; echo sums > "$s/rel/SHA256SUMS"; echo sig > "$s/rel/SHA256SUMS.asc"; echo old > "$s/rel/titer-1.0.0.spdx.json"
printf 'notices\n\nComponent                         Licence       Contained in\n\nJA4 specification (FoxIO)         BSD-3-Clause  titer (build feature ja4)\nSipHash reference implementation  CC0-1.0       titer\nmusl libc 1.2.5 and 1.2.6         MIT           the static binaries and the container image\n\n=====\ntext\n' > "$s/THIRD-PARTY-NOTICES"
c=0123456789abcdef0123456789abcdef01234567
(cd "$s" && SOURCE_DATE_EPOCH=1700000000 python3 "$sc/sbom.py" 2.3.4 $c https://example.org/o/titer rel "$s/a.json" > /dev/null \
    && SOURCE_DATE_EPOCH=1700000000 python3 "$sc/sbom.py" 2.3.4 $c https://example.org/o/titer rel "$s/b.json" > /dev/null) 2> "$tmp/err"
want=$(sha256sum < "$s/rel/titer_1.0.0_amd64.deb" | cut -d' ' -f1)
cmp -s "$s/a.json" "$s/b.json" && python3 - "$s/a.json" "$want" $c > "$tmp/out" 2>&1 <<'PY' && ok "sbom: an SPDX 2.3 document of the source, its components and the files, the same on a second run" || no "sbom: $(cat "$tmp/out" "$tmp/err")"
import json, sys
d = json.load(open(sys.argv[1]))
p = {x["name"]: x for x in d["packages"]}
assert d["spdxVersion"] == "SPDX-2.3" and d["dataLicense"] == "CC0-1.0", "the document"
assert d["creationInfo"]["created"] == "2023-11-14T22:13:20Z", d["creationInfo"]
t = p["titer"]
assert t["versionInfo"] == "2.3.4" and t["licenseDeclared"] == "AGPL-3.0-only" and t["downloadLocation"].endswith("@" + sys.argv[3]), t
assert p["JA4 specification (FoxIO)"]["licenseDeclared"] == "BSD-3-Clause" and p["SipHash reference implementation"]["licenseDeclared"] == "CC0-1.0"
assert not any("musl" in n for n in p), "a component of the static binaries"
assert sorted(p) == ["JA4 specification (FoxIO)", "SipHash reference implementation", "titer", "titer-1.0.0.tar.gz", "titer_1.0.0_amd64.deb"], sorted(p)
f = p["titer_1.0.0_amd64.deb"]
assert f["checksums"] == [{"algorithm": "SHA256", "checksumValue": sys.argv[2]}] and f["primaryPackagePurpose"] == "INSTALL", f
ids = {x["SPDXID"] for x in d["packages"]} | {"SPDXRef-DOCUMENT"}
assert len(ids) == len(d["packages"]) + 1, "ids repeat"
r = {(x["spdxElementId"], x["relationshipType"], x["relatedSpdxElement"]) for x in d["relationships"]}
assert all(a in ids and b in ids for a, _, b in r), "a relationship names no element"
assert ("SPDXRef-DOCUMENT", "DESCRIBES", t["SPDXID"]) in r and (f["SPDXID"], "GENERATED_FROM", t["SPDXID"]) in r
assert sum(1 for _, k, _ in r if k == "CONTAINS") == 2, r
PY

# ---- key.sh
if command -v gpg > /dev/null 2>&1; then
    g=$gh/gpg; mkdir -m 700 "$g"
    gen() { gpg --homedir "$g" --batch --quiet --pinentry-mode loopback --passphrase '' "$@" 2>> "$tmp/gpg.err"; }
    gen --quick-generate-key "titer test <test@example.org>" ed25519 cert never
    fpr=$(gpg --homedir "$g" --batch --list-keys --with-colons 2> /dev/null | awk -F: '$1 == "fpr" { print $10; exit }')
    gen --quick-add-key "$fpr" ed25519 sign never
    gen --quick-add-key "$fpr" cv25519 encr never
    key() {     # key EXPORT-OPTION [RELEASE_KEY]: key.sh on that export, in a keyring of its own
        rm -rf "$gh/k" && mkdir -m 700 "$gh/k"
        RELEASE_SIGNING_KEY=$(gpg --homedir "$g" --batch --armor --pinentry-mode loopback --passphrase '' "$1" "${3:-$fpr}" 2>> "$tmp/gpg.err") \
            GNUPGHOME=$gh/k RELEASE_KEY=${2-$fpr} sh "$sc/key.sh" 2> "$tmp/err"
        r=$?; gpgconf --homedir "$gh/k" --kill all 2> /dev/null; return $r
    }
    if [ -z "$fpr" ]; then no "key: no test key was made: $(cat "$tmp/gpg.err")"; else
    out=$(key --export-secret-subkeys) && [ "$out" = "$fpr" ] && ok "key: the export of the subkeys alone is taken and signs" \
        || no "key of the subkeys: $out $(cat "$tmp/err")"
    out=$(key --export-secret-subkeys ""); r=$?
    [ $r = 1 ] && [ -z "$out" ] && grep -q "the release key is 162CB4139CC7C77F0130CA89A29435275BEECF2B" "$tmp/err" \
        && ok "key: a key that is not the release key is refused" || no "key of another fingerprint: status $r $(cat "$tmp/err")"
    out=$(key --export-secret-keys); r=$?
    [ $r = 1 ] && [ -z "$out" ] && grep -q "secret part of the primary key" "$tmp/err" && ok "key: an export with the secret primary key is refused" \
        || no "key with its primary: status $r $(cat "$tmp/err")"
    gen --quick-generate-key "titer bare <bare@example.org>" ed25519 cert never
    bare=$(gpg --homedir "$g" --batch --list-keys --with-colons bare@example.org 2> /dev/null | awk -F: '$1 == "fpr" { print $10; exit }')
    gen --quick-add-key "$bare" cv25519 encr never
    out=$(key --export-secret-subkeys "$bare" "$bare"); r=$?
    [ $r = 1 ] && [ -z "$out" ] && grep -q "no usable secret subkey that signs" "$tmp/err" && ok "key: a key without a signing subkey is refused" \
        || no "key without a signing subkey: status $r $(cat "$tmp/err")"
    fi
    mkdir -m 700 "$gh/k2"; RELEASE_SIGNING_KEY='' GNUPGHOME=$gh/k2 sh "$sc/key.sh" > /dev/null 2> "$tmp/err"
    [ $? = 2 ] && ok "key: an empty RELEASE_SIGNING_KEY is refused" || no "key without the variable: $(cat "$tmp/err")"
else
    echo "skip key.sh: no gpg"
fi

# ---- ppa.sh
tar -C "$tmp" --transform 's,^v,titer-2.3.4,' -czf "$tmp/titer-2.3.4.tar.gz" v 2> /dev/null
sh "$sc/ppa.sh" "$tmp/titer-2.3.4.tar.gz" "$tmp/ppa0" 'Noble;x' > /dev/null 2> "$tmp/err"
[ $? = 2 ] && [ ! -d "$tmp/ppa0/Noble;x" ] && ok "ppa: a series that is no lower-case name is refused" || no "ppa with a bad series: $(cat "$tmp/err")"
if command -v debuild > /dev/null 2>&1 && command -v dh > /dev/null 2>&1 && command -v git > /dev/null 2>&1 \
        && [ "$(git -C "$top" rev-parse --show-toplevel 2> /dev/null)" = "$top" ]; then
    git -C "$top" archive --prefix="titer-$real/" HEAD | gzip -n > "$tmp/titer-$real.tar.gz"
    if SOURCE_DATE_EPOCH=1700000000 PPA_REVISION=3 sh "$sc/ppa.sh" "$tmp/titer-$real.tar.gz" "$tmp/ppa" noble > "$tmp/out" 2> "$tmp/err" \
            && grep -q "^Version: [0-9.-]*~noble3\$" "$tmp"/ppa/noble/titer_*~noble3_source.changes \
            && grep -q "^Distribution: noble\$" "$tmp"/ppa/noble/titer_*~noble3_source.changes \
            && ls "$tmp"/ppa/noble/titer_*~noble3.dsc "$tmp"/ppa/noble/titer_*~noble3.tar.xz > /dev/null 2>&1; then
        ok "ppa: the source package of a series, with its version and distribution"
    else no "ppa source package: $(cat "$tmp/out" "$tmp/err")"; fi
else
    echo "skip ppa.sh source package: no debuild, no debhelper or no git checkout"
fi

# ---- .copr/Makefile
if command -v rpmbuild > /dev/null 2>&1 && command -v git > /dev/null 2>&1 \
        && [ "$(git -C "$top" rev-parse --show-toplevel 2> /dev/null)" = "$top" ]; then
    git clone -q --no-hardlinks "$top" "$tmp/copr" && cp "$top/Makefile" "$tmp/copr/Makefile" && cp -r "$top/.copr" "$tmp/copr/" || exit 1
    (cd "$tmp/copr" && make -s -f .copr/Makefile srpm outdir="$tmp/srpm" > "$tmp/out" 2>&1) \
        && ls "$tmp"/srpm/titer-"$real"-*.src.rpm > /dev/null 2>&1 \
        && rpm -qpl "$tmp"/srpm/titer-"$real"-*.src.rpm 2> /dev/null | grep -q -x "titer-$real.tar.gz" \
        && ok "copr: make srpm writes the source RPM with the tarball of make dist" || no "copr srpm: $(tail -5 "$tmp/out")"
else
    echo "skip .copr/Makefile: no rpmbuild or no git checkout"
fi
echo "test_ci: $([ $fail = 0 ] && echo 'all passed' || echo failed)"
exit $fail
