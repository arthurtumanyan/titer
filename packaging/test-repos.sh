#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
# Installs titer from the public package repositories as docs/INSTALL.md says: the sh blocks of its sections
# "From the PPA" and "From COPR", run as written in clean containers (docker run --rm, memory limited), then checks
# of the result: titer -V lists the full features, the debug package holds the debug information of the installed
# binary's build ID, the removal leaves no titer behind. The cases run on the architecture of the host (amd64 or
# arm64; a board runs the same script):
#   ppa-noble, ppa-resolute          add-apt-repository, install, debug package, removal (ubuntu:24.04, ubuntu:26.04)
#   ppa-hand-noble, ppa-hand-resolute  the same with the source file and key by hand
#   copr-fedora-N                    dnf copr enable, install, debuginfo-install, removal (fedora:N)
#   copr-el9, copr-el10              the same on almalinux:9 and almalinux:10 (the EPEL chroots)
#   copr-upgrade                     the RPM of the release page (GitHub, fc45), then dnf upgrade from COPR (fedora:45)
# With no case named, the COPR cases run (Fedora 43, 44 and 45); the PPA cases are named and read their sections from
# INSTALL_DOC (a docs/INSTALL.md that holds "From the PPA" in full; the current one holds a single line until the first
# PPA build). Exit 0 when every case passes, 1 otherwise.
# usage: packaging/test-repos.sh [CASE...]
# shellcheck disable=SC2016 # the checks are shell text for the container, expanded there
set -u
top=$(cd "$(dirname "$0")/.." && pwd)
doc=${INSTALL_DOC:-$top/docs/INSTALL.md}
mem=${TEST_MEMORY:-3g}
tmp=$(mktemp -d "${TMPDIR:-$HOME/.cache}/titer-repos.XXXXXX") || exit 1
trap 'rm -rf "$tmp"' EXIT
fail=0

# block HEADING: the sh blocks of that ### section of docs/INSTALL.md
block() {
	awk -v h="### $1" '$0 == h {on = 1; next} on && /^##/ {exit} on && /^```sh$/ {b = 1; next} b && /^```$/ {b = 0; next} b' "$doc"
}

# the checks after the install, the debug package and the removal (not part of the documented commands)
check_installed='titer -V | grep -q "features:.* firewall" || { echo "CHECK titer -V without the full features"; exit 1; }
command -v titer-monitoring > /dev/null || { echo "CHECK no titer-monitoring"; exit 1; }'
check_debug_deb='id=$(od -An -tx1 -v /usr/sbin/titer | tr -d " \n" | grep -o "040000001400000003000000474e5500[0-9a-f]\{40\}" | head -1 | cut -c33-)
[ -n "$id" ] || { echo "CHECK no build ID in /usr/sbin/titer"; exit 1; }
f=/usr/lib/debug/.build-id/$(echo "$id" | cut -c1-2)/$(echo "$id" | cut -c3-).debug
[ -s "$f" ] || { echo "CHECK no debug file $f"; exit 1; }
echo "debug file $f"'
check_debug_rpm=$check_debug_deb'
[ -n "$(rpm -ql titer-debugsource | grep -m1 "/usr/src/debug/.*\.c$")" ] || { echo "CHECK titer-debugsource holds no source"; exit 1; }'
check_removed='[ ! -e /usr/sbin/titer ] || { echo "CHECK titer is still installed"; exit 1; }'

# run NAME IMAGE SCRIPT: the script in a clean container of IMAGE; its output in $tmp/NAME.log
run() {
	printf '%s\n' "$3" > "$tmp/$1.sh"
	if docker run --rm --memory "$mem" -e DEBIAN_FRONTEND=noninteractive -v "$tmp/$1.sh":/case.sh:ro "$2" \
			sh -c 'set -eux; . /case.sh' > "$tmp/$1.log" 2>&1; then
		echo "ok   $1 ($2): $(grep -m1 '^titer [0-9]' "$tmp/$1.log")"
	else
		fail=1
		echo "FAIL $1 ($2):"
		tail -25 "$tmp/$1.log" | sed 's/^/    /'
	fi
	[ -n "${KEEP_LOGS:-}" ] && cp "$tmp/$1.log" "$KEEP_LOGS/"
}

ppa() {	# ppa NAME IMAGE ADD-SECTION
	remove=$(block "Removal of the PPA packages")
	[ "$3" = "Adding the PPA by hand" ] && remove=$(printf '%s\n' "$remove" | sed '2s#.*#rm /etc/apt/sources.list.d/titer-ppa.sources /etc/apt/keyrings/titer-ppa.gpg#')
	run "$1" "$2" "$(block "$3")
$(block "Installing from the PPA")
$check_installed
$(block "Debug packages from the PPA")
$check_debug_deb
$remove
$check_removed
apt-get update"
}

copr() {	# copr NAME IMAGE
	run "$1" "$2" "$(block "Enabling the project")
$(block "Installing from COPR")
$check_installed
$(block "Debug packages from COPR")
$check_debug_rpm
$(block "Removal of the COPR packages")
$check_removed"
}

upgrade() {	# the RPM of the release page, then the build of the project replaces it
	arch=$(uname -m)
	run copr-upgrade fedora:45 "dnf -y install https://github.com/arthurtumanyan/titer/releases/download/v1.0.0/titer-1.0.0-1.fc45.$arch.rpm
rpm -q titer | grep -q '^titer-1.0.0-1.fc45'
$(block "Enabling the project")
dnf -y upgrade titer
titer -V
rpm -q titer | grep -v '^titer-1.0.0-1.fc45'"
}

[ -f "$doc" ] || { echo "test-repos: no $doc" >&2; exit 2; }
[ $# -gt 0 ] || set -- copr-fedora-43 copr-fedora-44 \
	copr-fedora-45 copr-el9 copr-el10 copr-upgrade
for c in "$@"; do
	case $c in
	ppa-noble) ppa "$c" ubuntu:24.04 "Adding the PPA" ;;
	ppa-resolute) ppa "$c" ubuntu:26.04 "Adding the PPA" ;;
	ppa-hand-noble) ppa "$c" ubuntu:24.04 "Adding the PPA by hand" ;;
	ppa-hand-resolute) ppa "$c" ubuntu:26.04 "Adding the PPA by hand" ;;
	copr-fedora-[0-9]*) copr "$c" "fedora:${c#copr-fedora-}" ;;
	copr-el9) copr "$c" almalinux:9 ;;
	copr-el10) copr "$c" almalinux:10 ;;
	copr-upgrade) upgrade ;;
	*) echo "test-repos: unknown case $c" >&2; exit 2 ;;
	esac
done
exit $fail
