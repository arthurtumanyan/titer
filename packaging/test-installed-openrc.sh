#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
# Runs as root inside an Alpine container whose init is busybox init with OpenRC (packaging/docker-test.sh),
# with the packages built for that image in /out (release r0, and r1 for the upgrade). Installs them and checks
# what docs/INSTALL.md promises for Alpine. Prints "ok" and "FAIL" lines; every wait is bounded. Then a removal
# without titer-openrc, with a titer started by hand.
# proves: F-PACKAGES F-CONFIG-SET F-LICENCES
set -u
fail=0
ok()  { printf 'ok   %s\n' "$1"; }
bad() { printf 'FAIL %s\n' "$1"; fail=1; }
check() { name=$1; shift; if "$@" > /dev/null 2>&1; then ok "$name"; else bad "$name"; fi; }
# waits up to $1 tenths of a second for a command to succeed
wait_for() { n=$1; shift; i=0; until "$@" > /dev/null 2>&1; do i=$((i + 1)); [ $i -lt "$n" ] || return 1; sleep 0.1; done; }
pid() { cat /run/titer/titer.pid 2> /dev/null; }
# a request through the HTTP proxy; a file, so that the "sh -c" of the checks can run it too
printf '#!/bin/sh\nexec curl -fsS -o /dev/null -x http://127.0.0.1:3910 -u prom:s3cret http://127.0.0.1:9190/metrics\n' > /tmp/proxied
# (run with sh: /tmp of the container is mounted noexec)
proxied() { sh /tmp/proxied; }

version=$(sed -n 's/^pkgver=//p' /src/packaging/alpine/APKBUILD)
r0="/out/titer-$version-r0.apk /out/titer-openrc-$version-r0.apk /out/titer-doc-$version-r0.apk"
r1="/out/titer-$version-r1.apk /out/titer-openrc-$version-r1.apk /out/titer-doc-$version-r1.apk"
echo "packages: $r0"
# the build's signing key: apk checks the packages' signatures against it
cp /out/*.rsa.pub /etc/apk/keys/

check "OpenRC is running" test -e /run/openrc/softlevel
check "syslog is running" rc-service syslog status
# shellcheck disable=SC2086
check "install apk (signed)" apk add -q $r0
# the installed binary, for the check that it is stripped (packaging/check-stripped.sh, run by docker-test.sh)
cp "$(command -v titer)" /out/installed-titer.bin 2> /dev/null || rm -f /out/installed-titer.bin
check "user titer exists" getent passwd titer
check "group titer exists" getent group titer
check "user titer has no login shell" sh -c 'getent passwd titer | grep -q -e nologin -e /bin/false'
for f in /usr/sbin/titer /usr/sbin/titerctl /etc/titer/titer.conf /etc/titer/rules.conf /etc/logrotate.d/titer \
        /etc/init.d/titer /etc/conf.d/titer /usr/share/doc/titer/docs/INSTALL.md /usr/share/doc/titer/examples/titer.conf /usr/share/doc/titer/examples/pages/deny.html; do
    check "installed $f" test -e "$f"
done
check "man pages installed" sh -c 'ls /usr/share/man/man8/titer.8* /usr/share/man/man8/titerctl.8* /usr/share/man/man5/titer.conf.5*'
# the licence and the third-party notices of package $1 in /usr/share/licenses/$1, the source's files, and the
# package's license field; titer --licences prints both
{ cat /src/LICENSE; echo; cat /src/THIRD-PARTY-NOTICES; } > /tmp/licences.want
licences() {
    check "$1: /usr/share/licenses/$1/LICENSE is LICENSE" cmp -s /usr/share/licenses/$1/LICENSE /src/LICENSE
    check "$1: /usr/share/licenses/$1/THIRD-PARTY-NOTICES is THIRD-PARTY-NOTICES" \
        cmp -s /usr/share/licenses/$1/THIRD-PARTY-NOTICES /src/THIRD-PARTY-NOTICES
    check "$1: license $2" sh -c "apk info --license $1 | grep -qxF '$2'"
    [ "$1" = titer-doc ] || check "$1: titer --licences prints LICENSE and THIRD-PARTY-NOTICES" sh -c 'titer --licences | cmp -s - /tmp/licences.want'
}
licences titer AGPL-3.0-only
licences titer-doc AGPL-3.0-only
check "titer -V reports $version" sh -c "titer -V 2>&1 | grep -q 'titer $version'"
check "shipped configuration is valid" titer -t -c /etc/titer/titer.conf
check "rc-service titer checkconfig" rc-service titer checkconfig
# /etc/titer/examples: the example configurations of the build's features (none active; /out/examples-full.txt is
# make list-examples, packaging/docker-test.sh); apk keeps a changed file of /etc on an upgrade and a removal
(cd /etc/titer/examples 2> /dev/null && find . -type f | sed 's,^\./,,' | sort) > /tmp/examples.got
check "/etc/titer/examples: the examples of the build ($(grep -c . /out/examples-full.txt) files)" \
    sh -c 'test -s /out/examples-full.txt && cmp -s /out/examples-full.txt /tmp/examples.got'
check "an example passes titer -t (/etc/titer/examples/elite.conf)" titer -t -c /etc/titer/examples/elite.conf
check "the default titer.conf names the examples directory" grep -q '^# .*/etc/titer/examples' /etc/titer/titer.conf
check "binary links only the C library (musl)" sh -c "! ldd /usr/sbin/titer | grep -v -e ld-musl -e libc.musl | grep -q ."

# Alpine packages leave enabling and starting to the administrator
check "service not in a runlevel after installation" sh -c '! rc-update show default | grep -qw titer'
check "rc-update add titer default" rc-update add titer default
check "rc-service titer start" rc-service titer start
check "service started" rc-service titer status
check "pid file names the running titer" sh -c 'test "$(ps -o comm= -p "$(cat /run/titer/titer.pid)")" = titer'
check "service runs as titer" sh -c 'ps -o user= -p "$(cat /run/titer/titer.pid)" | grep -qx titer'
# CAP_NET_BIND_SERVICE (bit 10) and nothing else, ambient: the conf.d default
check "only cap_net_bind_service, ambient" sh -c 'p=$(cat /run/titer/titer.pid); grep -q "^CapEff:.*0000000000000400$" /proc/$p/status && grep -q "^CapAmb:.*0000000000000400$" /proc/$p/status'
check "no_new_privs set" sh -c 'grep -q "^NoNewPrivs:.*1$" /proc/$(cat /run/titer/titer.pid)/status'
check "control socket in /run/titer" wait_for 50 test -S /run/titer/titer.sock
check "titerctl stats answers" sh -c 'titerctl stats | grep -q "\"connections\""'
check "no admin endpoint out of the box (every local user could read /stats on loopback)" sh -c '! curl -sS -o /dev/null http://127.0.0.1:9180/metrics'
# the endpoint as titer.conf describes it: the two lines uncommented, with a login file
cp /etc/titer/titer.conf /tmp/titer.conf.shipped
(umask 077; echo 'prom:s3cret' > /etc/titer/admin.users)
chown titer:titer /etc/titer/admin.users
sed -i 's|^#   admin 127.0.0.1:9180$|admin 127.0.0.1:9180|; s|^#   admin_users |admin_users |' /etc/titer/titer.conf
check "admin endpoint enabled as titer.conf describes: restart" sh -c 'rc-service titer restart && rc-service titer status'
check "... a request without the login: 401" wait_for 50 sh -c 'test "$(curl -sS -o /dev/null -w "%{http_code}" http://127.0.0.1:9180/metrics)" = 401'
check "metrics on 127.0.0.1:9180 with the login" sh -c 'curl -fsS -u prom:s3cret http://127.0.0.1:9180/metrics | grep -q "^titer_"'
# the destination of the proxied requests: another titer process's admin endpoint (titer refuses to connect to
# its own)
printf 'listen 127.0.0.1:3990 proxy\ndefault deny\nadmin 127.0.0.1:9190\nadmin_users none\n' > /tmp/target.conf
cp /usr/sbin/titer /usr/local/bin/titer-target   # its own name: the checks of "no titer process" do not count it
titer-target -c /tmp/target.conf 2> /tmp/target.err &
check "a second titer as the proxied requests' destination" wait_for 50 sh -c 'curl -fsS http://127.0.0.1:9190/metrics | grep -q "^titer_"'
check "request through the HTTP proxy" proxied
check "request through the SOCKS5 proxy" sh -c 'curl -fsS -x socks5h://127.0.0.1:1080 -u prom:s3cret http://127.0.0.1:9190/metrics | grep -q "^titer_"'
# the same socks listener serves SOCKS 4 (an IPv4 address) and 4a (a host name, resolved by titer)
check "request through the SOCKS 4 proxy" sh -c 'curl -fsS --socks4 127.0.0.1:1080 -u prom:s3cret http://127.0.0.1:9190/metrics | grep -q "^titer_"'
check "request through the SOCKS 4a proxy (name resolved by titer)" sh -c 'curl -fsS --socks4a 127.0.0.1:1080 -u prom:s3cret http://localhost:9190/metrics | grep -q "^titer_"'
check "access log in syslog" wait_for 50 sh -c 'grep "titer\[" /var/log/messages | grep -q "\"listener\":\"http\""'
check "titer's own messages in syslog" sh -c 'grep "titer:" /var/log/messages | grep -q "started .* worker(s)"'

pid1=$(pid)
check "rc-service titer reload" rc-service titer reload
check "started after reload, same process" sh -c "rc-service titer status && test \"\$(cat /run/titer/titer.pid)\" = $pid1"
check "reload logged (titerctl reload: rc-service waits for it)" wait_for 50 sh -c 'grep -q "configuration and rules reloaded (titerctl reload)" /var/log/messages'
# a reload titer refuses: rc-service fails, the same process serves on
cp /etc/titer/rules.conf /tmp/rules.conf.orig
echo '* -> no_such_action' >> /etc/titer/rules.conf
check "a refused reload: rc-service titer reload fails" sh -c '! rc-service titer reload'
check "... the same process serves on" sh -c "rc-service titer status && test \"\$(cat /run/titer/titer.pid)\" = $pid1 && sh /tmp/proxied"
cp /tmp/rules.conf.orig /etc/titer/rules.conf

# the shipped logrotate file: the access log in /var/log/titer is rotated and titer reopens it
cp /etc/titer/titer.conf /tmp/titer.conf.orig
sed -i 's|^access_log syslog json|access_log /var/log/titer/access.log json|' /etc/titer/titer.conf
# (a reload keeps the access log as it is: a restart opens the new one)
check "rc-service titer restart" rc-service titer restart
check "access log to a file after the restart" wait_for 50 sh -c 'sh /tmp/proxied && test -s /var/log/titer/access.log'
check "logrotate rotates it" sh -c 'logrotate -f /etc/logrotate.d/titer && test -s /var/log/titer/access.log.1'
check "titer writes a new access.log after the rotation" wait_for 50 sh -c 'sh /tmp/proxied && test -s /var/log/titer/access.log'
check "rotated file not written any more" sh -c 'a=$(wc -c < /var/log/titer/access.log.1); b=$(wc -c < /var/log/titer/access.log); sh /tmp/proxied && sleep 0.3 && test "$(wc -c < /var/log/titer/access.log.1)" = "$a" && test "$(wc -c < /var/log/titer/access.log)" -gt "$b"'
cp /tmp/titer.conf.orig /etc/titer/titer.conf
rc-service titer restart > /dev/null
pid1=$(pid)

# an upgrade to r1: the post-upgrade script hands over by SIGUSR2, OpenRC follows the pid file
echo "# changed by the test" >> /etc/titer/examples/elite.conf
# shellcheck disable=SC2086
check "upgrade to r1" apk add -q $r1
check "upgrade: a changed example kept" grep -qx '# changed by the test' /etc/titer/examples/elite.conf
check "upgrade: r1 installed" sh -c "apk list -I titer | grep -q 'titer-$version-r1 '"
check "upgrade: a new process" wait_for 100 sh -c "p=\$(cat /run/titer/titer.pid); test -n \"\$p\" && test \"\$p\" != $pid1 && kill -0 \$p"
check "upgrade: handed over by SIGUSR2" sh -c 'grep -q "upgrade: the new titer" /var/log/messages'
check "upgrade: the old process ended" wait_for 100 sh -c "! kill -0 $pid1"
check "upgrade: OpenRC sees the service started" rc-service titer status
check "proxy works after the upgrade" proxied
check "rc-service titer upgrade (by hand)" sh -c "p=\$(cat /run/titer/titer.pid); rc-service titer upgrade && test \"\$(cat /run/titer/titer.pid)\" != \$p"
check "rc-service titer stop" rc-service titer stop
check "stopped: no titer process" wait_for 50 sh -c '! pgrep -x titer'
check "rc-service titer start again" rc-service titer start

t1=/out/titer-$version-r1.apk

cp /tmp/titer.conf.shipped /etc/titer/titer.conf          # as shipped again: the removal checks
echo "# changed by the test" >> /etc/titer/rules.conf
check "remove apk" apk del -q titer titer-openrc titer-doc
check "service stopped by the removal" wait_for 50 sh -c '! pgrep -x titer'
check "binary removed" test ! -e /usr/sbin/titer
check "init script removed" test ! -e /etc/init.d/titer
check "unchanged configuration removed" test ! -e /etc/titer/titer.conf
check "changed configuration kept" test -e /etc/titer/rules.conf
check "unchanged examples removed" test ! -e /etc/titer/examples/forward.conf
check "a changed example kept" grep -qx '# changed by the test' /etc/titer/examples/elite.conf

# removal of titer without titer-openrc: a titer started by hand ends once apk is done
check "install titer alone (no titer-openrc)" sh -c "apk add -q $t1 && ! apk info -e titer-openrc > /dev/null"
/usr/sbin/titer -c /etc/titer/titer.conf > /tmp/hand.log 2>&1 &
check "titer started by hand" wait_for 50 sh -c 'p=$(cat /run/titer/titer.pid) && test "$(cat /proc/$p/comm)" = titer && sh /tmp/proxied'
hand=$(pid)
check "apk del titer" apk del -q titer
check "... the titer started by hand ended after the removal" wait_for 300 sh -c "! kill -0 $hand"

exit $fail
