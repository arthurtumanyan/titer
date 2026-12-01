#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
# Checks of the installed OpenWrt package, run as root inside OpenWrt (BusyBox ash) by
# packaging/openwrt-qemu.py:  test-installed-openwrt.sh STEP PKGDIR
# STEP: install (titer, the full variant), base, redirect-on, redirect-check, rest, variants, stuck (each variant
# refused beside titer leaving nothing, opkg's stuck state with a package that has no conflicts, the recovery and
# the switch both ways), feed (titer from the signed feed: test-installed-openwrt.sh feed PKGDIR ADDRESS).
# The LAN address is 192.168.1.1 (eth0, br-lan); uhttpd on port 80 is the server behind titer.
# Output: "ok N - text" or "not ok N - text"; the exit status is the number of failed checks.
# proves: F-OPENWRT F-OPENWRT-FEED F-CONFIG-SET F-LICENCES

step=$1
pkgdir=$2
n=0
failed=0
ok() { n=$((n + 1)); echo "ok $step.$n - $*"; }
nok() { n=$((n + 1)); failed=$((failed + 1)); echo "not ok $step.$n - $*"; }
check() { desc=$1; shift; if "$@" > /tmp/check.out 2>&1; then ok "$desc"; else nok "$desc"; sed 's/^/#   /' /tmp/check.out; fi; }
info() { echo "# $*"; }

if command -v apk > /dev/null 2>&1; then fmt=apk; else fmt=ipk; fi
pkg_file() { if [ $fmt = apk ]; then ls "$pkgdir/$1"-1*.apk; else ls "$pkgdir/$1"_*.ipk; fi; }
pkg_add() { if [ $fmt = apk ]; then apk add --allow-untrusted "$(pkg_file "$1")"; else opkg install "$(pkg_file "$1")"; fi; }
pkg_del() { if [ $fmt = apk ]; then apk del "$1"; else opkg remove "$1"; fi; }
pkg_reinstall() {
	if [ $fmt = apk ]; then apk fix --reinstall --allow-untrusted "$1"
	else opkg install --force-reinstall "$(pkg_file "$1")"; fi
}

pid() { pidof titer | cut -d' ' -f1; }
# bounded waits in seconds (OpenWrt's BusyBox sleep takes whole seconds only)
wait_for() { t=$1; shift; i=0; while ! "$@" > /dev/null 2>&1; do i=$((i + 1)); [ $i -ge "$t" ] && return 1; sleep 1; done; }
# permission string of a file (no stat in OpenWrt's BusyBox)
mode() { ls -l "$1" | cut -d' ' -f1; }
running() { [ -n "$(pid)" ]; }
stopped() { [ -z "$(pid)" ]; }
log_has() { logread -e titer | grep -q -- "$1"; }
# the HTTP proxy listener: uhttpd's page through titer
via_proxy() { http_proxy=http://127.0.0.1:3910 wget -q -O /dev/null http://192.168.1.1/; }
# the SOCKS listener (127.0.0.1:1080): uhttpd's page (192.168.1.1:80) through titer with BusyBox nc, the
# request bytes written at once (titer reads them in turn); $1 is 5, 4 (an IPv4 address) or 4a (a host name)
via_socks() {
	case $1 in
	5) hello='\005\001\000\005\001\000\001\300\250\001\001\000\120' ;;
	4) hello='\004\001\000\120\300\250\001\001\000' ;;
	4a) hello='\004\001\000\120\000\000\000\001\000192.168.1.1\000' ;;
	esac
	{ printf "$hello"; printf 'GET / HTTP/1.0\r\nHost: 192.168.1.1\r\n\r\n'; } | nc 127.0.0.1 1080 | tr -d '\000' | grep -q 'HTTP/1\.[01] [1-5][0-9][0-9]'
}
new_pid() { p=$(pid); [ -n "$p" ] && [ "$p" != "$1" ]; }
# the files of /etc/titer/examples; the example set of a variant is make list-examples of its features
# ($pkgdir/examples-VARIANT.txt, written by packaging/openwrt-build.sh); the configuration files a package lists
examples_are() { (cd /etc/titer/examples 2> /dev/null && find . -type f | sed 's,^\./,,' | sort) > /tmp/examples.got
	cmp "$pkgdir/examples-$1.txt" /tmp/examples.got || { echo "found:"; cat /tmp/examples.got; return 1; }; }
conffile_examples_are() { cat /usr/lib/opkg/info/"$2".conffiles /lib/apk/packages/"$2".conffiles 2> /dev/null \
	| sed -n 's,^/etc/titer/examples/,,p' | sort > /tmp/examples.conf; cmp "$pkgdir/examples-$1.txt" /tmp/examples.conf; }
same_conf() { cmp -s /etc/titer/titer.conf /tmp/titer.conf.orig && cmp -s /etc/titer/rules.conf /tmp/rules.conf.orig; }

case $step in
install)
	check "the package installs ($fmt)" pkg_add titer
	check "user titer exists" id titer
	check "titer -V runs" titer -V
	info "$(titer -V 2>&1 | head -2 | tr '\n' ' ')"
	# the licence and the third-party notices, as in the source ($pkgdir/LICENSE, THIRD-PARTY-NOTICES)
	check "/usr/share/doc/titer/LICENSE is LICENSE" cmp -s /usr/share/doc/titer/LICENSE "$pkgdir/LICENSE"
	check "/usr/share/doc/titer/THIRD-PARTY-NOTICES is THIRD-PARTY-NOTICES" \
		cmp -s /usr/share/doc/titer/THIRD-PARTY-NOTICES "$pkgdir/THIRD-PARTY-NOTICES"
	{ cat "$pkgdir/LICENSE"; echo; cat "$pkgdir/THIRD-PARTY-NOTICES"; } > /tmp/licences.want
	check "titer --licences prints both" sh -c 'titer --licences | cmp -s - /tmp/licences.want'
	check "the shipped configuration is valid" titer -t -c /etc/titer/titer.conf
	check "titer.conf mode 0644" test "$(mode /etc/titer/titer.conf)" = -rw-r--r--
	check "/etc/titer/examples: the examples of the full variant ($(grep -c . "$pkgdir/examples-full.txt") files)" examples_are full
	check "/etc/titer/examples: every example a configuration file of the package" conffile_examples_are full titer
	check "an example passes titer -t (/etc/titer/examples/elite.conf)" titer -t -c /etc/titer/examples/elite.conf
	check "/etc/config/titer mode 0600" test "$(mode /etc/config/titer)" = -rw-------
	check "titerctl is installed with the full variant" test -L /usr/sbin/titerctl
	check "the service is enabled" /etc/init.d/titer enabled
	check "the service runs after installation" wait_for 5 running
	cp /etc/titer/titer.conf /tmp/titer.conf.orig
	cp /etc/titer/rules.conf /tmp/rules.conf.orig
	;;
base)
	p=$(pid)
	uid=$(id -u titer)
	check "titer runs as user titer" sh -c "grep -q '^Uid:[[:space:]]*$uid[[:space:]]' /proc/$p/status"
	info "$(grep -i '^cap' /proc/$p/status | tr '\n' ' ')"
	check "procd knows the instance" sh -c 'ubus call service list "{\"name\":\"titer\"}" | grep -q "\"running\": true"'
	check "seccomp: the system call filter is in place" log_has "seccomp: system call filter in place"
	if log_has "landlock: file system access restricted"; then ok "landlock: file system rules in place"
	elif log_has "landlock: this kernel has no Landlock"; then ok "landlock: missing in this kernel, titer runs on (warning logged)"
	else nok "landlock: neither rules nor the warning in the log"; fi
	logread -e titer | grep -e seccomp -e landlock | sed 's/^/#   /'
	check "HTTP proxy: uhttpd through titer" via_proxy
	check "SOCKS5 proxy: uhttpd through titer" via_socks 5
	check "SOCKS 4 on the same listener" via_socks 4
	check "SOCKS 4a on the same listener (name resolved by titer)" via_socks 4a
	check "access log line in the system log (syslog json)" sh -c 'logread -e titer | grep -q "\"listener\":\"http\".*\"dst\":\"192.168.1.1:80\""'
	check "titerctl stats over the admin socket" sh -c 'titerctl -c /etc/titer/titer.conf stats | grep -q .'
	check "no admin endpoint out of the box (every local user could read /stats on loopback)" \
		sh -c '! wget -q -O /dev/null http://127.0.0.1:9180/metrics'
	# reload: rules changed, titerctl reload through the init script (it waits), same process
	echo 'dst 192.168.1.1/32 -> deny' > /etc/titer/rules.conf
	cat /tmp/rules.conf.orig >> /etc/titer/rules.conf
	check "reload: init script succeeds" /etc/init.d/titer reload
	check "reload: the new rule refuses uhttpd as soon as the init script returns" sh -c '! http_proxy=http://127.0.0.1:3910 wget -q -O /dev/null http://192.168.1.1/'
	check "reload: same process (no restart)" sh -c "[ \"\$(pidof titer)\" = $p ]"
	check "reload: logged" log_has "reloaded (titerctl reload)"
	cp /tmp/rules.conf.orig /etc/titer/rules.conf
	/etc/init.d/titer reload
	check "reload: allowed again" via_proxy
	# without admin_socket titerctl has no socket to ask (exit status 3): the init script sends SIGHUP
	grep -v '^admin_socket ' /tmp/titer.conf.orig > /etc/titer/titer.conf
	check "reload without admin_socket: init script succeeds" /etc/init.d/titer reload
	check "reload without admin_socket: SIGHUP, logged" wait_for 5 log_has "reloaded (SIGHUP)"
	cp /tmp/titer.conf.orig /etc/titer/titer.conf
	/etc/init.d/titer reload
	# a broken configuration: reload refuses, the running titer keeps serving
	echo 'no_such_directive 1' >> /etc/titer/titer.conf
	check "reload with an error: init script fails" sh -c '! /etc/init.d/titer reload'
	check "reload with an error: logged" log_has "has errors (titer -t -c /etc/titer/titer.conf)"
	cp /tmp/titer.conf.orig /etc/titer/titer.conf
	check "reload with an error: still the same process" sh -c "[ \"\$(pidof titer)\" = $p ]"
	check "reload with an error: still serving" via_proxy
	# respawn by procd (respawn timeout 5 s)
	p=$(pid)
	kill -9 "$p"
	check "procd respawns titer after SIGKILL" wait_for 15 new_pid "$p"
	check "respawned titer serves" wait_for 5 via_proxy
	# stop and start
	check "stop" /etc/init.d/titer stop
	check "stop: no titer process" wait_for 5 stopped
	check "start with an error refused" sh -c 'echo "no_such_directive 1" >> /etc/titer/titer.conf; /etc/init.d/titer start; cp /tmp/titer.conf.orig /etc/titer/titer.conf; sleep 1; ! pidof titer'
	# /var is /tmp, where every user may create names: a link put at a directory the init script makes is
	# refused, /var/run/titer (titer's) as well as /var/lib/titer (root's: the journal of titer system apply)
	mkdir -p /tmp/victim
	chmod 0755 /tmp/victim
	rm -rf /var/run/titer
	ln -s /tmp/victim /var/run/titer
	check "start with a link at /var/run/titer refused, with the reason in the log" \
		sh -c '/etc/init.d/titer start; sleep 1; ! pidof titer && logread -e titer | grep -q "not started: /var/run/titer: /var/run/titer is a link"'
	check "... the directory it names is unchanged (root's, 0755)" sh -c 'ls -ld /tmp/victim | grep -q "^drwxr-xr-x .* root .*root "'
	rm /var/run/titer
	mkdir -p /tmp/lib
	rm -rf /tmp/lib/titer
	ln -s /tmp/victim /tmp/lib/titer
	check "start with a link at /var/lib/titer refused, with the reason in the log" \
		sh -c '/etc/init.d/titer start; sleep 1; ! pidof titer && logread -e titer | grep -q "not started: /var/lib/titer: /var/lib/titer is a link"'
	check "... the directory it names is unchanged and empty" sh -c 'ls -ld /tmp/victim | grep -q "^drwxr-xr-x .* root .*root " && [ -z "$(ls -A /tmp/victim)" ]'
	rm /tmp/lib/titer
	check "start" /etc/init.d/titer start
	check "start: running" wait_for 5 running
	# the control socket made: the redirect step's reload asks titer over it (a reload during the start finds none)
	check "start: the control socket is there" wait_for 5 test -S /var/run/titer/titer.sock
	check "start: /var/lib/titer made, root's, mode 0755 (made after every boot: /var is in memory)" \
		sh -c 'ls -ld /var/lib/titer | grep -q "^drwxr-xr-x .* root .*root "'
	check "start: /var/run/titer is titer's, mode 0750" sh -c 'ls -ld /var/run/titer | grep -q "^drwxr-x--- .* titer .*titer "'
	rm -rf /tmp/victim
	;;
redirect-on)
	uci set titer.main.redirect=1 && uci commit titer
	check "redirect on: reload" /etc/init.d/titer reload
	check "redirect on: nftables table inet titer" sh -c 'nft list table inet titer | grep -q "iifname \"br-lan\" tcp dport { 80, 443 } redirect to :8443"'
	logread -e titer > /tmp/log.before
	;;
redirect-check)
	# the host fetched http://192.168.1.1/ through br-lan (packaging/openwrt-qemu.py)
	check "redirect: the LAN client's connection went through titer's transparent listener" \
		sh -c 'logread -e titer | grep -q "\"listener\":\"lan\".*\"dst\":\"192.168.1.1:80\""'
	uci set titer.main.redirect=0 && uci commit titer
	check "redirect off: reload" /etc/init.d/titer reload
	check "redirect off: table removed" sh -c '! nft list table inet titer'
	uci set titer.main.redirect=1 && uci commit titer
	/etc/init.d/titer reload
	check "stop removes the redirect" sh -c '/etc/init.d/titer stop && ! nft list table inet titer'
	uci set titer.main.redirect=0 && uci commit titer
	/etc/init.d/titer start
	check "running again" wait_for 5 running
	;;
rest)
	uci set titer.main.enabled=0 && uci commit titer
	/etc/init.d/titer reload
	check "enabled 0: reload stops titer" wait_for 5 stopped
	uci set titer.main.enabled=1 && uci commit titer
	/etc/init.d/titer reload
	check "enabled 1: reload starts titer" wait_for 5 running
	# a changed configuration file survives a reinstallation of the package
	echo '# local change' >> /etc/titer/rules.conf
	cp /etc/titer/examples/elite.conf /tmp/elite.conf.orig
	echo '# local change' >> /etc/titer/examples/elite.conf
	check "reinstall" pkg_reinstall titer
	check "reinstall: the changed rules.conf is kept" grep -q '^# local change' /etc/titer/rules.conf
	check "reinstall: the changed example is kept" grep -q '^# local change' /etc/titer/examples/elite.conf
	# opkg puts the package's version of a changed configuration file beside it (NAME-opkg); apk keeps it silently
	if [ $fmt = ipk ]; then
		check "reinstall: the package's version of the changed example beside it (elite.conf-opkg)" \
			cmp /tmp/elite.conf.orig /etc/titer/examples/elite.conf-opkg
	fi
	rm -f /etc/titer/*-opkg /etc/titer/examples/*-opkg
	cp /tmp/rules.conf.orig /etc/titer/rules.conf
	cp /tmp/elite.conf.orig /etc/titer/examples/elite.conf
	check "reinstall: titer runs" wait_for 5 running
	;;
variants)
	echo '# local change' >> /etc/titer/rules.conf
	check "full variant removed" pkg_del titer
	check "removal stops titer" wait_for 5 stopped
	check "removal: no binary left" sh -c '! test -e /usr/sbin/titer'
	check "removal: the changed rules.conf is kept" grep -q '^# local change' /etc/titer/rules.conf
	check "removal: the unchanged titer.conf is removed" sh -c '! test -e /etc/titer/titer.conf'
	check "removal: the unchanged examples are removed" sh -c '! test -e /etc/titer/examples/elite.conf'
	rm -f /etc/titer/rules.conf
	for v in forward mini; do
		check "titer-$v installs" pkg_add titer-$v
		check "titer-$v: features" sh -c "titer -V | grep -q 'features: $( [ $v = mini ] && echo minimal || echo 'lists via httpproxy headers')'"
		info "$(titer -V 2>&1 | grep features)"
		check "titer-$v: shipped configuration valid" titer -t -c /etc/titer/titer.conf
		check "titer-$v: /etc/titer/examples holds the examples of its features ($(grep -c . "$pkgdir/examples-$v.txt") files)" examples_are $v
		check "titer-$v: every example a configuration file of the package" conffile_examples_are $v titer-$v
		check "titer-$v: no titerctl" sh -c '! test -e /usr/sbin/titerctl'
		check "titer-$v: runs" wait_for 5 running
		if [ $v = forward ]; then check "titer-forward: HTTP proxy" wait_for 5 via_proxy; fi
		check "titer-$v removed" pkg_del titer-$v
		check "titer-$v: removal stops titer" wait_for 5 stopped
	done
	check "the full variant installs again" pkg_add titer
	check "full: runs" wait_for 5 running
	check "the variants conflict (titer-mini next to titer refused)" sh -c "! $( [ $fmt = apk ] && echo "apk add --allow-untrusted $(pkg_file titer-mini)" || echo "opkg install $(pkg_file titer-mini)")"
	check "full: still installed" test -x /usr/sbin/titerctl
	;;
stuck)
	# titer (the full variant) is installed: the variants step ends with it. Each variant installed beside it is
	# refused by its own conflicts, which leaves nothing in the package database; then the stuck state of opkg
	# (24.10) with a package whose conflicts do not name the installed one (titer-mini of the packages published
	# before every variant named every other one): refused only for a file titer owns, it stays in
	# /usr/lib/opkg/status as "install ... not-installed" and blocks titer-forward and titer until the recovery of
	# docs/INSTALL.md "OpenWrt" takes it out
	stale() { grep -A4 '^Package: titer' /usr/lib/opkg/status 2> /dev/null | grep -q '^Status: install .* not-installed$'; }
	installed() { grep -c '^Status: install [a-z,]* installed$' /usr/lib/opkg/status 2> /dev/null; }
	for v in titer-forward titer-mini; do
		if [ $fmt = apk ]; then
			check "$v beside titer refused" sh -c "! apk add --allow-untrusted $(pkg_file $v)"
			check "... and nothing of $v kept (apk world, installed packages)" sh -c "! grep -q '^$v' /etc/apk/world && ! apk info -e $v"
		else
			opkg install "$(pkg_file $v)" > /tmp/o 2>&1; rc=$?
			check "$v beside titer refused by its own conflicts" sh -c "[ $rc != 0 ] && grep -q 'check_conflicts_for: The following packages conflict with $v' /tmp/o"
			check "... and no entry of $v left in the opkg status file" sh -c "! grep -q '^Package: $v\$' /usr/lib/opkg/status"
		fi
	done
	check "titer: still installed and running" sh -c 'test -x /usr/sbin/titerctl && pidof titer > /dev/null'
	if [ $fmt = ipk ]; then
		# a titer-mini without conflicts: the package as it was published before, its control file without the line
		rm -rf /tmp/old && mkdir -p /tmp/old/c && cd /tmp/old && tar -xzf "$(pkg_file titer-mini)" && tar -xzf control.tar.gz -C c \
			&& sed -i '/^Conflicts:/d' c/control && (cd c && tar -czf ../control.tar.gz ./*) \
			&& tar -czf /tmp/old-mini.ipk ./debian-binary ./data.tar.gz ./control.tar.gz; cd /
		check "a titer-mini without conflicts (as published before) beside titer: refused for titer's files" sh -c \
			"! opkg install /tmp/old-mini.ipk > /tmp/o 2>&1 && grep -q 'check_data_file_clashes' /tmp/o"
		check "... the stuck state: titer-mini wanted, not installed, in the opkg status file" stale
		check "titer removed" pkg_del titer
		check "the stuck state: titer-forward refused for a conflict with titer-mini, which is not installed" sh -c \
			"! opkg install $(pkg_file titer-forward) > /tmp/o 2>&1 && grep -q 'titer-mini' /tmp/o"
		check "the stuck state: titer itself refused as well" sh -c "! opkg install $(pkg_file titer) > /tmp/o 2>&1 && grep -q 'titer-mini' /tmp/o"
		n0=$(installed)
		# the recovery of docs/INSTALL.md "OpenWrt", as written there
		awk 'BEGIN { RS = ""; ORS = "\n\n" } !(/^Package: titer/ && /(^|\n)Status: [^\n]* not-installed(\n|$)/)' /usr/lib/opkg/status > /tmp/opkg-status \
			&& cat /tmp/opkg-status > /usr/lib/opkg/status
		check "recovery: no titer entry wanted but not installed is left" sh -c '! grep -A4 "^Package: titer" /usr/lib/opkg/status | grep -q "^Status: install .* not-installed$"'
		check "recovery: every installed package still listed ($n0)" test "$(installed)" = "$n0"
		check "recovery: opkg reads its database (opkg list-installed)" sh -c 'opkg list-installed | grep -q "^busybox "'
		check "after the recovery titer-forward installs" pkg_add titer-forward
		check "titer-forward runs" wait_for 5 running
	else
		check "titer removed" pkg_del titer
		check "titer-forward installs" pkg_add titer-forward
		check "titer-forward runs" wait_for 5 running
	fi
	# the switch of docs/INSTALL.md both ways, in one command line each
	if [ $fmt = apk ]; then sw() { apk del "$1" && apk add --allow-untrusted "$(pkg_file "$2")"; }
	else sw() { opkg remove "$1" && opkg install "$(pkg_file "$2")"; }; fi
	check "switch titer-forward -> titer (remove, then install, one command line)" sw titer-forward titer
	check "titer runs" wait_for 5 running
	check "... the full features (socks)" sh -c "titer -V | grep -q '^features: .* socks'"
	check "switch titer -> titer-forward" sw titer titer-forward
	check "titer-forward runs" wait_for 5 running
	check "... the forward features (no socks)" sh -c "! titer -V | grep -q '^features: .* socks'"
	check "switch titer-forward -> titer again" sw titer-forward titer
	check "titer runs" wait_for 5 running
	[ $fmt = apk ] || check "no titer entry wanted but not installed after the switches" sh -c '! grep -A4 "^Package: titer" /usr/lib/opkg/status | grep -q "^Status: install .* not-installed$"'
	;;
feed)
	# titer from the signed feed (packaging/openwrt-feed.sh) over HTTP, with the commands of docs/INSTALL.md "OpenWrt";
	# $3 is the address of packaging/openwrt-qemu.py's server: feed/ the feed, redir/ redirections to it (as the
	# download address of a GitHub release answers), foreign/ the packages signed with another key, tampered/ the
	# indexes changed after their signature. titer (the full variant) is installed: the stuck step ends with it, and
	# this step ends with titer installed from the feed. The distribution's own feeds are set aside meanwhile (the
	# guest may have no internet) and put back at the end.
	base=${3:-}
	[ -n "$base" ] || { nok "no address of the feed"; exit 1; }
	check "titer removed" pkg_del titer
	if [ $fmt = apk ]; then
		mv /etc/apk/repositories.d/distfeeds.list /tmp/distfeeds.save
		feed() { echo "$base/$1/packages.adb" > /etc/apk/repositories.d/customfeeds.list; apk update > /tmp/upd 2>&1; }
		add() { apk add titer; }
		refused() { feed "$1"; if apk add titer > /tmp/add 2>&1; then apk del titer > /dev/null 2>&1; cat /tmp/add; return 1; fi; }
	else
		mv /etc/opkg/distfeeds.conf /tmp/distfeeds.save
		cp /etc/opkg/customfeeds.conf /tmp/customfeeds.save
		feed() { cp /tmp/customfeeds.save /etc/opkg/customfeeds.conf; echo "src/gz titer $base/$1" >> /etc/opkg/customfeeds.conf; opkg update > /tmp/upd 2>&1; }
		add() { opkg install titer; }
		refused() { feed "$1"; if opkg install titer > /tmp/add 2>&1; then opkg remove titer > /dev/null 2>&1; cat /tmp/add; return 1; fi; }
	fi
	check "without the feed's key, its index is refused" refused redir
	if [ $fmt = apk ]; then
		check "the key installed (wget into /etc/apk/keys)" wget -q -O /etc/apk/keys/titer-feed.pem "$base/redir/titer-feed.pem"
		info "sha256 of the key: $(sha256sum /etc/apk/keys/titer-feed.pem | cut -d' ' -f1)"
	else
		check "the key fetched (wget)" wget -q -O /tmp/titer-feed.pub "$base/redir/titer-feed.pub"
		check "the key installed (opkg-key add)" opkg-key add /tmp/titer-feed.pub
		fp=$(usign -F -p /tmp/titer-feed.pub)
		info "fingerprint of the key: $fp"
		check "the key is /etc/opkg/keys/FINGERPRINT" test -s "/etc/opkg/keys/$fp"
	fi
	check "an index signed with another key is refused" refused foreign
	check "an index changed after its signature is refused" refused tampered
	check "the feed's index is taken (through a redirection)" feed redir
	check "titer installs from the feed" add
	if [ $fmt = apk ]; then
		check "... the version of the feed" sh -c "apk info -e titer && apk list --installed titer | grep -q '^titer-1'"
	else
		check "... the version of the feed" sh -c "opkg list-installed titer | grep -q '^titer - 1'"
	fi
	check "... and runs" wait_for 5 running
	check "... titer -V" titer -V
	# the distribution's feeds back, the test feed and key out
	if [ $fmt = apk ]; then
		mv /tmp/distfeeds.save /etc/apk/repositories.d/distfeeds.list
		: > /etc/apk/repositories.d/customfeeds.list
		rm -f /etc/apk/keys/titer-feed.pem
	else
		mv /tmp/distfeeds.save /etc/opkg/distfeeds.conf
		cp /tmp/customfeeds.save /etc/opkg/customfeeds.conf
		rm -f "/etc/opkg/keys/$fp"
	fi
	;;
*)
	echo "unknown step $step" >&2
	exit 99
	;;
esac
exit $failed
