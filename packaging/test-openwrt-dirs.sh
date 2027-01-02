#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
# The directories the OpenWrt init script makes as root (dirs() in packaging/openwrt/net/titer/files/titer.init),
# checked on this machine: in a user and mount namespace, a tmpfs root with OpenWrt's layout (/var
# world-writable and sticky like OpenWrt's /var = /tmp, /var/run and /var/log root's), the users root,
# titer and nobody, and the script's functions run unchanged as root. Links and directories planted
# by nobody must never be followed or handed to titer.
#   packaging/test-openwrt-dirs.sh [titer.init]      (exit 77: no user namespace with a second uid)
# proves: F-OPENWRT
set -u
ROOT=$(cd "$(dirname "$0")/.." && pwd)
INIT=$(realpath "${1:-$ROOT/packaging/openwrt/net/titer/files/titer.init}")

if [ -z "${TITER_DIRS_INNER:-}" ]; then
	if ! unshare -m --map-root-user --map-auto true 2> /dev/null; then
		echo "test-openwrt-dirs: skipped (no user namespace with --map-auto: newuidmap, /etc/subuid)"
		exit 77
	fi
	exec unshare -m --map-root-user --map-auto env TITER_DIRS_INNER=1 sh "$0" "$INIT"
fi

if [ "${TITER_DIRS_INNER:-}" = 1 ]; then
	# the new root: a tmpfs of this namespace's root, the system's programs bound in
	N=$(mktemp -d)
	mount -t tmpfs none "$N" || exit 1
	chmod 0755 "$N"
	for d in usr bin sbin lib lib64 lib32 libx32 dev; do
		[ -e "/$d" ] || continue
		mkdir "$N/$d"
		mount --rbind "/$d" "$N/$d"
	done
	mkdir -m 0755 "$N/etc" "$N/t"
	printf 'root:x:0:0::/:/bin/sh\ntiter:x:2000:2000::/:/bin/false\nnobody:x:65534:65534::/:/bin/false\n' > "$N/etc/passwd"
	printf 'root:x:0:\ntiter:x:2000:\nnogroup:x:65534:\n' > "$N/etc/group"
	cp "$1" "$N/t/titer.init"
	cp "$0" "$N/t/run.sh"
	exec chroot "$N" env TITER_DIRS_INNER=2 /bin/sh /t/run.sh /t/titer.init
fi

# ---- inside the new root, as its root -----------------------------------------------------------------
umask 022
fail=0
n=0
t_ok() { n=$((n + 1)); echo "ok   $*"; }
t_bad() { n=$((n + 1)); echo "FAIL $*"; fail=$((fail + 1)); }
t_check() { name=$1; shift; if "$@" > /tmp/out 2>&1; then t_ok "$name"; else t_bad "$name"; sed 's/^/     /' /tmp/out; fi; }
as_nobody() { setpriv --reuid=65534 --regid=65534 --clear-groups "$@"; }
# the owner and the 10 letters of the mode: ls -l adds a marker to them on some systems (SELinux ".", an ACL "+")
owner_mode() { set -- $(ls -ld "$1"); printf '%s %.10s\n' "$3" "$1"; }
logger() { :; }                                     # no syslog here

mkdir -m 1777 /tmp /var                             # OpenWrt: /var is /tmp
mkdir -m 0755 /var/run /var/log /victim /etc2       # made by OpenWrt's boot script, and root's directories
. "$1"

# dirs for DIRS=$1 is refused, its message naming $2
refused() { out=$( (DIRS=$1; dirs) 2>&1 ) && return 1; echo "$out"; case $out in *"$2"*) ;; *) return 1 ;; esac; }
is() { [ "$(owner_mode "$1")" = "$2" ] || { echo "$1: $(owner_mode "$1")"; return 1; }; }

# /var/lib does not exist at boot: nobody makes it and a link titer -> /victim in it
as_nobody mkdir /var/lib
as_nobody ln -s /victim /var/lib/titer
t_check "dirs: the start makes /var/run/titer and /var/log/titer" dirs
t_check "... /var/run/titer: titer's, mode 0750" is /var/run/titer "titer drwxr-x---"
t_check "... /var/log/titer: the same" is /var/log/titer "titer drwxr-x---"
t_check "... a link nobody planted at /var/lib/titer is not followed: /victim stays root's, mode 0755" \
	is /victim "root drwxr-xr-x"
t_check "dirs again (a restart): the existing directories are accepted" dirs

# the checks of dir_safe on other places (DIRS as a package variant could name them)
as_nobody ln -s /etc2 /var/lnk
t_check "a link of nobody's on the way (/var/lnk -> /etc2): refused with the reason" \
	refused /var/lnk/titer "/var/lnk is missing or not root's"
t_check "... nothing made where it points" test ! -e /etc2/titer
t_check "... /etc2 unchanged" is /etc2 "root drwxr-xr-x"
t_check "a directory in one writable by others (/var itself): refused with the reason" \
	refused /var/titer "/var is writable by group or others"
t_check "... not made" test ! -e /var/titer
ln -s /victim /var/run/titer2
t_check "the directory itself a link (even root's): refused with the reason" refused /var/run/titer2 "is a link"
t_check "... /victim unchanged" is /victim "root drwxr-xr-x"
mkdir /var/log/other
chown nobody /var/log/other
t_check "an existing directory of another user: refused with the reason" \
	refused /var/log/other "is not a directory of root's or titer's"
t_check "... left as it is" is /var/log/other "nobody drwxr-xr-x"
echo "test-openwrt-dirs: $((n - fail))/$n checks passed"
[ $fail = 0 ]
