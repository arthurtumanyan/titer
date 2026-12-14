#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
# Runs inside a clean container (packaging/docker-test.sh): installs the build dependencies, builds the
# native packages (rpm, deb, apk) from a copy of /src and puts them into /out, owned by the
# caller of docker-test.sh. LINT=0 leaves out rpmlint and lintian; JOBS=N builds the deb (and the apk: abuild reads JOBS) with N parallel jobs (the
# rpm: %make_build uses every processor).
# DEPS_ONLY=1 installs the build dependencies (and the linter with LINT=1) and stops: the container may be kept by
# the caller as a builder image; SKIP_DEPS=1 builds in such an image without installing anything.
set -eu
# /out belongs to the caller of docker-test.sh also when the build fails
trap 'chown -R "${HOST_UID:-0}:${HOST_GID:-0}" /out 2> /dev/null || true' EXIT
# the tools to read the package's build dependencies, then those dependencies (from the spec or
# debian/control, so that a missing one fails here; abuild reads the APKBUILD)
if command -v apk > /dev/null 2>&1; then
    kind=apk
elif command -v dnf > /dev/null 2>&1; then
    kind=rpm
else
    kind=deb
    export DEBIAN_FRONTEND=noninteractive
fi
# abuild of Alpine 3.25 keeps its keys in ~/.config/abuild unless ABUILD_USERDIR names the directory; ~/.abuild,
# the directory of earlier releases, is named for every release, so that the copies below find the key
if [ "$kind" = apk ]; then export ABUILD_USERDIR="$HOME/.abuild"; fi
if [ "${SKIP_DEPS:-0}" != 1 ]; then
    if [ "$kind" = apk ]; then
        # abuild installs makedepends and checkdepends itself (-r); installed here too, so that a builder image has them;
        # the signing key is made for this build (or this builder image)
        apk add -q alpine-sdk bash git tar > /dev/null
        apk add -q $(. /src/packaging/alpine/APKBUILD; echo $makedepends $checkdepends) > /dev/null
        abuild-keygen -a -n -q 2> /dev/null || abuild-keygen -a -n
        cp ~/.abuild/*.rsa.pub /etc/apk/keys/
    elif [ "$kind" = rpm ]; then
        dnf -y -q install rpm-build git-core tar 'dnf-command(builddep)' > /dev/null
        dnf -y -q builddep /src/packaging/titer.spec > /dev/null
        if [ "${LINT:-1}" = 1 ]; then
            # rpmlint; RHEL and its rebuilds have it in EPEL only
            dnf -y -q install rpmlint > /dev/null 2>&1 || { dnf -y -q install epel-release > /dev/null && dnf -y -q install rpmlint > /dev/null; }
        fi
    else
        apt-get -qq update
        apt-get -qq -y install --no-install-recommends build-essential dpkg-dev git ca-certificates > /dev/null
        (cd /src && apt-get -qq -y build-dep --no-install-recommends ./ > /dev/null)
        [ "${LINT:-1}" = 0 ] || apt-get -qq -y install --no-install-recommends lintian > /dev/null
    fi
fi
if [ "${DEPS_ONLY:-0}" = 1 ]; then
    echo "container-build: dependencies installed"
    exit 0
fi
mkdir -p /build/titer
# owned by root, who builds here (/src belongs to the caller of docker-test.sh)
tar -C /src --exclude=./build --exclude=./debian/titer --exclude=./debian/titer-doc --exclude=./debian/titer-monitoring -cf - . | tar -C /build/titer --no-same-owner -xf -
cd /build/titer
git config --global --add safe.directory /build/titer 2> /dev/null || true
make clean > /dev/null
if [ "$kind" = apk ]; then
    [ "${CHECK:-1}" = 1 ] || nocheck=1
    # abuild refuses root unless -F
    make apk ABUILD_FLAGS=-F NOCHECK=${nocheck:-} APKREL=1    # -r1: the upgrade test
    cp build/pkg/titer-*.apk ~/.abuild/*.rsa.pub /out/
elif [ "$kind" = rpm ]; then
    [ "${CHECK:-1}" = 1 ] || nocheck="--nocheck"
    make dist > /dev/null
    mkdir -p build/rpm
    # binary packages only (-bb): no source RPM is made or published
    rpmbuild -bb ${nocheck:-} packaging/titer.spec --define "_topdir /build/titer/build/rpm" --define "_sourcedir /build/titer/build"
    cp build/rpm/RPMS/*/titer-*.rpm /out/
    sh packaging/check-debug.sh rpm build/rpm/RPMS
    if [ "${LINT:-1}" = 1 ]; then
        # rpmlint (installed with the dependencies) with the filters of packaging/titer.rpmlintrc: no errors (its exit
        # status), warnings printed
        echo "=== rpmlint"
        # (rpmlint 1.x of EPEL 9 reads the same file with -f)
        if rpmlint --help 2>&1 | grep -q -e '--rpmlintrc'; then rc=-r; else rc=-f; fi
        rpmlint $rc packaging/titer.rpmlintrc build/rpm/RPMS/*/titer-*.rpm
    fi
else
    # (added to the DEB_BUILD_OPTIONS of the caller: nostrip, noopt)
    [ "${CHECK:-1}" = 1 ] || export DEB_BUILD_OPTIONS="${DEB_BUILD_OPTIONS:+$DEB_BUILD_OPTIONS }nocheck"
    [ -z "${JOBS:-}" ] || export DEB_BUILD_OPTIONS="${DEB_BUILD_OPTIONS:-} parallel=$JOBS"
    make deb
    cp build/pkg/titer_*.deb build/pkg/titer-doc_*.deb build/pkg/titer-monitoring_*.deb /out/
    # the debug symbol package (.deb on Debian, .ddeb on Ubuntu), checked against the binary; none is made with
    # DEB_BUILD_OPTIONS=nostrip (the debug information stays in the binary) or noautodbgsym
    dbgsym=
    case " ${DEB_BUILD_OPTIONS:-} " in
    *" nostrip "* | *" noautodbgsym "*) ;;
    *) dbgsym=$(ls build/pkg/titer-dbgsym_*); cp $dbgsym /out/; sh packaging/check-debug.sh deb build/pkg ;;
    esac
    if [ "${LINT:-1}" = 1 ]; then
        # lintian with debian/titer.lintian-overrides: no error or warning tag; info tags are printed (the
        # lintian of Debian 12 has two that later ones dropped, and an override of them would be unused there)
        echo "=== lintian"
        lintian --fail-on error,warning --display-info build/pkg/titer_*.deb $dbgsym build/pkg/titer-doc_*.deb build/pkg/titer-monitoring_*.deb
    fi
fi
chown -R "${HOST_UID:-0}:${HOST_GID:-0}" /out
ls -l /out
echo "container-build: done"
