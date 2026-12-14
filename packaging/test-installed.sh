#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
# Runs as root inside a container whose init is systemd (packaging/docker-test.sh), with the package
# built for that image in /out. Installs it and checks what docs/INSTALL.md promises. Prints "ok" and
# "FAIL" lines; every wait is bounded.
# proves: F-PACKAGES F-SD-TEMPLATE F-CONFIG-SET F-LICENCES
set -u
fail=0
ok()  { printf 'ok   %s\n' "$1"; }
bad() { printf 'FAIL %s\n' "$1"; fail=1; }
check() { name=$1; shift; if "$@" > /dev/null 2>&1; then ok "$name"; else bad "$name"; fi; }
# waits up to $1 tenths of a second for a command to succeed
wait_for() { n=$1; shift; i=0; until "$@" > /dev/null 2>&1; do i=$((i + 1)); [ $i -lt "$n" ] || return 1; sleep 0.1; done; }

if command -v dpkg > /dev/null 2>&1 && ls /out/titer_*.deb > /dev/null 2>&1; then
    kind=deb; pkg=$(ls /out/titer_*.deb | head -1); docpkg=$(ls /out/titer-doc_*.deb | head -1)
    # container images leave out documentation and manual pages (dpkg path-exclude); the test wants them
    rm -f /etc/dpkg/dpkg.cfg.d/excludes /etc/dpkg/dpkg.cfg.d/docker
    # and forbid packages to start services (policy-rc.d exits 101); a real system has no such file
    rm -f /usr/sbin/policy-rc.d
    install() { DEBIAN_FRONTEND=noninteractive apt-get -qq -y install "$pkg"; }
    reinstall() { DEBIAN_FRONTEND=noninteractive apt-get -qq -y install --reinstall "$pkg"; }
    remove() { DEBIAN_FRONTEND=noninteractive apt-get -qq -y remove titer; }
    purge() { DEBIAN_FRONTEND=noninteractive apt-get -qq -y purge titer; }
    install_doc() { DEBIAN_FRONTEND=noninteractive apt-get -qq -y install "$docpkg"; }
    installed() { [ "$(dpkg-query -W -f='${db:Status-Status}' "$1" 2> /dev/null)" = installed ]; }
    filelist() { dpkg -L "$1"; }
    conffiles() { dpkg-query -W -f='${Conffiles}\n' "$1" | awk '{ print $1 }'; }
else
    kind=rpm; pkg=$(ls /out/titer-[0-9]*.rpm | grep -v '\.src\.rpm$' | head -1)
    installed() { rpm -q "$1" > /dev/null 2>&1; }
    filelist() { rpm -ql "$1"; }
    conffiles() { rpm -qc "$1"; }
    # container images leave out documentation and manual pages (tsflags=nodocs); the test wants them
    install() { dnf -y -q --setopt=tsflags= install "$pkg"; }
    reinstall() { dnf -y -q --setopt=tsflags= reinstall "$pkg"; }
    remove() { dnf -y -q remove titer; }
    purge() { true; }
fi
echo "package: $pkg"
version=$(sed -n 's/^Version: *//p' /src/packaging/titer.spec)

# titer's licence and the third-party notices of package $1, the same as the source's LICENSE and
# THIRD-PARTY-NOTICES: deb in /usr/share/doc/PACKAGE/copyright (the licence as its last paragraph) and
# /usr/share/doc/titer/THIRD-PARTY-NOTICES, rpm in /usr/share/licenses/PACKAGE (%license); titer --licences
# prints both
licences() {
    if [ "$kind" = deb ]; then
        c=/usr/share/doc/$1/copyright
        check "$1: $c ends with the licence (LICENSE)" sh -c "sed -e 's/^ \\.\$//' -e 's/^ //' $c | tail -n \$(wc -l < /src/LICENSE) | cmp -s - /src/LICENSE"
        check "$1: $c names the licence AGPL-3.0-only" grep -qx 'License: AGPL-3.0-only' "$c"
        n=/usr/share/doc/titer/THIRD-PARTY-NOTICES
    else
        check "$1: /usr/share/licenses/$1/LICENSE is LICENSE" cmp -s /usr/share/licenses/$1/LICENSE /src/LICENSE
        check "$1: rpm marks it as the licence" sh -c "rpm -q --licensefiles $1 | grep -qx /usr/share/licenses/$1/LICENSE"
        n=/usr/share/licenses/$1/THIRD-PARTY-NOTICES
    fi
    check "$1: $n is THIRD-PARTY-NOTICES" cmp -s "$n" /src/THIRD-PARTY-NOTICES
    check "$1: titer --licences prints LICENSE and THIRD-PARTY-NOTICES" \
        sh -c '{ cat /src/LICENSE; echo; cat /src/THIRD-PARTY-NOTICES; } > /tmp/licences.want; titer --licences | cmp -s - /tmp/licences.want'
}

check "systemd is init" test "$(cat /proc/1/comm)" = systemd
check "install $kind" install
# the installed binary, for the check that it is stripped (packaging/check-stripped.sh, run by docker-test.sh)
cp "$(command -v titer)" /out/installed-titer.bin 2> /dev/null || rm -f /out/installed-titer.bin
check "user titer exists" getent passwd titer
check "group titer exists" getent group titer
check "user titer has no login shell" sh -c 'getent passwd titer | grep -q -e nologin -e /bin/false'
for f in /usr/sbin/titer /usr/sbin/titerctl /etc/titer/titer.conf /etc/titer/rules.conf /etc/logrotate.d/titer \
        /usr/lib/systemd/system/titer.service /usr/lib/systemd/system/titer@.service /usr/lib/systemd/system/titer.socket /usr/lib/sysusers.d/titer.conf \
        /usr/lib/systemd/system/titer-system.service /usr/lib/systemd/system/titer-system@.service \
        /usr/share/doc/titer/examples/titer.conf /usr/share/doc/titer/examples/pages/deny.html; do
    check "installed $f" test -e "$f"
done
if [ "$kind" = deb ]; then
    # the guides and the handbook are in titer-doc; titer keeps the README, the changelog and the examples
    check "titer alone: README and changelog" sh -c 'ls /usr/share/doc/titer/README.md* /usr/share/doc/titer/CHANGELOG.md* /usr/share/doc/titer/copyright'
    check "titer alone: no guides, no handbook (titer-doc)" sh -c '! ls -d /usr/share/doc/titer/docs'
    check "titer suggests titer-doc" sh -c "dpkg-query -W -f='\${Suggests}' titer | grep -q titer-doc"
    check "install titer-doc ($(basename "$docpkg"))" install_doc
    check "titer-doc: Architecture all" sh -c "dpkg-query -W -f='\${Architecture}' titer-doc | grep -qx all"
    check "titer-doc: the handbook chapters" sh -c 'ls /usr/share/doc/titer/docs/handbook/02-install.md*'
    check "titer-doc: THIRD-PARTY-NOTICES" cmp -s /usr/share/doc/titer-doc/THIRD-PARTY-NOTICES /src/THIRD-PARTY-NOTICES
    check "titer-doc: copyright with the licence" grep -qx 'License: AGPL-3.0-only' /usr/share/doc/titer-doc/copyright
fi
licences titer
check "installed /usr/share/doc/titer/docs/INSTALL.md" sh -c 'ls /usr/share/doc/titer/docs/INSTALL.md*'   # .gz: dh_compress
check "man pages installed" sh -c 'ls /usr/share/man/man8/titer.8* /usr/share/man/man8/titerctl.8* /usr/share/man/man5/titer.conf.5*'
check "titer -V reports $version" sh -c "titer -V 2>&1 | grep -q 'titer $version'"
check "shipped configuration is valid" titer -t -c /etc/titer/titer.conf
# /etc/titer/examples: the example configurations of the build's features (none active), each a configuration file
# of the package (dpkg conffile, %config(noreplace)); /out/examples-*.txt: make list-examples (packaging/docker-test.sh)
examples() { (cd /etc/titer/examples 2> /dev/null && find . -type f | sed 's,^\./,,' | sort); }
examples_of() { conffiles "$1" | sed -n 's,^/etc/titer/examples/,,p' | sort; }
examples > /tmp/examples.got; examples_of titer > /tmp/examples.conffiles
check "/etc/titer/examples: the examples of the build ($(grep -c . /out/examples-full.txt) files)" \
    sh -c 'test -s /out/examples-full.txt && cmp -s /out/examples-full.txt /tmp/examples.got'
check "/etc/titer/examples: every example a configuration file of the package" cmp -s /out/examples-full.txt /tmp/examples.conffiles
check "/etc/titer/examples: files 0644, directories 0755" sh -c 'test -z "$(find /etc/titer/examples -type f ! -perm 0644; find /etc/titer/examples -type d ! -perm 0755)"'
check "an example passes titer -t (/etc/titer/examples/elite.conf)" titer -t -c /etc/titer/examples/elite.conf
check "the default titer.conf names the examples directory" grep -q '^# .*/etc/titer/examples' /etc/titer/titer.conf
check "binary links only libc" sh -c "! ldd /usr/sbin/titer | grep -v -e linux-vdso -e 'libc\.so' -e ld-linux -e libatomic | grep -q ."

# Debian enables and starts the service on installation; Fedora leaves that to the administrator
if [ "$kind" = deb ]; then
    check "service enabled by the package" systemctl is-enabled -q titer.service
else
    check "service not enabled by the package (Fedora presets)" sh -c '! systemctl is-enabled -q titer.service'
    check "systemctl enable --now titer" systemctl enable --now titer.service
fi
check "service active" wait_for 100 systemctl is-active -q titer.service
check "service runs as titer" sh -c 'ps -o user= -p "$(systemctl show -p MainPID --value titer.service)" | grep -qx titer'
check "control socket in /run/titer" wait_for 50 test -S /run/titer/titer.sock
check "titerctl stats answers" sh -c 'titerctl stats | grep -q "\"connections\""'
check "no admin endpoint out of the box (every local user could read /stats on loopback)" sh -c '! curl -sS -o /dev/null http://127.0.0.1:9180/metrics'
# the endpoint as titer.conf describes it: the two lines uncommented, with a login file
cp /etc/titer/titer.conf /tmp/titer.conf.shipped
(umask 077; echo 'prom:s3cret' > /etc/titer/admin.users)
chown titer:titer /etc/titer/admin.users
sed -i 's|^#   admin 127.0.0.1:9180$|admin 127.0.0.1:9180|; s|^#   admin_users |admin_users |' /etc/titer/titer.conf
check "admin endpoint enabled as titer.conf describes: restart" sh -c 'systemctl restart titer.service && systemctl is-active -q titer.service'
check "... a request without the login: 401" wait_for 50 sh -c 'test "$(curl -sS -o /dev/null -w "%{http_code}" http://127.0.0.1:9180/metrics)" = 401'
check "metrics on 127.0.0.1:9180 with the login" sh -c 'curl -fsS -u prom:s3cret http://127.0.0.1:9180/metrics | grep -q "^titer_"'
# the destination of the proxied requests: another titer process's admin endpoint (titer refuses to connect to
# its own)
printf 'listen 127.0.0.1:3990 proxy\ndefault deny\nadmin 127.0.0.1:9190\nadmin_users none\n' > /tmp/target.conf
cp /usr/sbin/titer /usr/local/bin/titer-target   # its own name: the checks of "no titer process" do not count it
titer-target -c /tmp/target.conf 2> /tmp/target.err &
check "a second titer as the proxied requests' destination" wait_for 50 sh -c 'curl -fsS http://127.0.0.1:9190/metrics | grep -q "^titer_"'
check "request through the HTTP proxy" sh -c 'curl -fsS -x http://127.0.0.1:3910 -u prom:s3cret http://127.0.0.1:9190/metrics | grep -q "^titer_"'
check "request through the SOCKS5 proxy" sh -c 'curl -fsS -x socks5h://127.0.0.1:1080 -u prom:s3cret http://127.0.0.1:9190/metrics | grep -q "^titer_"'
# the same socks listener serves SOCKS 4 (an IPv4 address) and 4a (a host name, resolved by titer)
check "request through the SOCKS 4 proxy" sh -c 'curl -fsS --socks4 127.0.0.1:1080 -u prom:s3cret http://127.0.0.1:9190/metrics | grep -q "^titer_"'
check "request through the SOCKS 4a proxy (name resolved by titer)" sh -c 'curl -fsS --socks4a 127.0.0.1:1080 -u prom:s3cret http://localhost:9190/metrics | grep -q "^titer_"'
check "access log in the journal" wait_for 50 sh -c 'journalctl -t titer --no-pager -o cat | grep -q "\"listener\":\"http\""'

pid1=$(systemctl show -p MainPID --value titer.service)
check "systemctl reload titer" systemctl reload titer.service
check "active after reload, same process" sh -c "systemctl is-active -q titer.service && test \"\$(systemctl show -p MainPID --value titer.service)\" = $pid1"

# the shipped logrotate file: the access log in /var/log/titer is rotated and titer reopens it
command -v logrotate > /dev/null 2>&1 || { command -v apt-get > /dev/null 2>&1 && DEBIAN_FRONTEND=noninteractive apt-get -qq -y install logrotate > /dev/null 2>&1; }
cp /etc/titer/titer.conf /tmp/titer.conf.orig
sed -i 's|^access_log syslog json|access_log /var/log/titer/access.log json|' /etc/titer/titer.conf
# (a reload keeps the access log as it is: a restart opens the new one)
check "access log to a file after a restart" sh -c 'systemctl restart titer.service && sleep 0.5 && curl -fsS -o /dev/null -x http://127.0.0.1:3910 -u prom:s3cret http://127.0.0.1:9190/metrics && wait_n=0; until test -s /var/log/titer/access.log; do wait_n=$((wait_n + 1)); test $wait_n -lt 50 || exit 1; sleep 0.1; done'
check "logrotate rotates it" sh -c 'logrotate -f /etc/logrotate.d/titer && test -s /var/log/titer/access.log.1'
check "titer writes a new access.log after the rotation" wait_for 50 sh -c 'curl -fsS -o /dev/null -x http://127.0.0.1:3910 -u prom:s3cret http://127.0.0.1:9190/metrics && test -s /var/log/titer/access.log'
check "rotated file not written any more" sh -c 'a=$(wc -c < /var/log/titer/access.log.1); b=$(wc -c < /var/log/titer/access.log); curl -fsS -o /dev/null -x http://127.0.0.1:3910 -u prom:s3cret http://127.0.0.1:9190/metrics && sleep 0.3 && test "$(wc -c < /var/log/titer/access.log.1)" = "$a" && test "$(wc -c < /var/log/titer/access.log)" -gt "$b"'
cp /tmp/titer.conf.orig /etc/titer/titer.conf
systemctl restart titer.service
wait_for 100 systemctl is-active -q titer.service
pid1=$(systemctl show -p MainPID --value titer.service)

# a second instance from the template: /etc/titer/second.conf, its own directories
cat > /etc/titer/second.conf <<'CONF'
listen 127.0.0.1:3911 proxy name=second
rules rules.conf
pid_file /run/titer-second/titer.pid
admin_socket /run/titer-second/titer.sock
access_log /var/log/titer/second/access.log json
CONF
check "instance titer@second starts" systemctl start titer@second.service
check "instance active beside titer.service" sh -c 'systemctl is-active -q titer@second.service && systemctl is-active -q titer.service'
check "instance runs as titer" sh -c 'ps -o user= -p "$(systemctl show -p MainPID --value titer@second.service)" | grep -qx titer'
check "instance: pid file and control socket in /run/titer-second" sh -c 'test -S /run/titer-second/titer.sock && test "$(cat /run/titer-second/titer.pid)" = "$(systemctl show -p MainPID --value titer@second.service)"'
check "instance: titerctl stats through its socket" sh -c 'titerctl -s /run/titer-second/titer.sock stats | grep -q "\"connections\""'
check "instance: request through its proxy, logged in /var/log/titer/second" wait_for 50 sh -c 'curl -fsS -o /dev/null -x http://127.0.0.1:3911 -u prom:s3cret http://127.0.0.1:9190/metrics && grep -q "\"listener\":\"second\"" /var/log/titer/second/access.log'
check "instance: logrotate rotates its access log" sh -c 'logrotate -f /etc/logrotate.d/titer && test -s /var/log/titer/second/access.log.1'
check "instance: titer@second writes a new access.log after the rotation" wait_for 50 sh -c 'curl -fsS -o /dev/null -x http://127.0.0.1:3911 -u prom:s3cret http://127.0.0.1:9190/metrics && test -s /var/log/titer/second/access.log'
check "stopping titer.service leaves the instance and /run/titer-second" sh -c 'systemctl stop titer.service && systemctl is-active -q titer@second.service && titerctl -s /run/titer-second/titer.sock stats | grep -q "\"connections\""'
systemctl start titer.service
wait_for 100 systemctl is-active -q titer.service
pid1=$(systemctl show -p MainPID --value titer.service)
pid2=$(systemctl show -p MainPID --value titer@second.service)

echo "# changed by the test" >> /etc/titer/examples/elite.conf
check "reinstall (upgrade path)" reinstall
check "upgrade: a changed example kept" grep -qx '# changed by the test' /etc/titer/examples/elite.conf
check "upgrade: a new main process" wait_for 100 sh -c "p=\$(systemctl show -p MainPID --value titer.service); test -n \"\$p\" && test \"\$p\" != 0 && test \"\$p\" != $pid1"
check "upgrade: no restart by systemd" sh -c 'test "$(systemctl show -p NRestarts --value titer.service)" = 0'
check "upgrade: handed over by SIGUSR2" sh -c 'journalctl -u titer.service --no-pager -o cat | grep -q "upgrade: the new titer"'
check "proxy works after the upgrade" sh -c 'curl -fsS -x http://127.0.0.1:3910 -u prom:s3cret http://127.0.0.1:9190/metrics | grep -q "^titer_"'
check "upgrade: the instance handed over by SIGUSR2 too, no restart" wait_for 100 sh -c "p=\$(systemctl show -p MainPID --value titer@second.service); test -n \"\$p\" && test \"\$p\" != 0 && test \"\$p\" != $pid2 && test \"\$(systemctl show -p NRestarts --value titer@second.service)\" = 0"

cp /tmp/titer.conf.shipped /etc/titer/titer.conf          # as shipped again: the removal checks
echo "# changed by the test" >> /etc/titer/rules.conf
check "remove $kind" remove
check "service stopped after removal" sh -c '! systemctl is-active -q titer.service'
check "instance stopped after removal" sh -c '! systemctl is-active -q titer@second.service'
check "binary removed" test ! -e /usr/sbin/titer
check "unit removed" test ! -e /usr/lib/systemd/system/titer.service
check "template removed" test ! -e /usr/lib/systemd/system/titer@.service
check "changed configuration kept" sh -c 'test -e /etc/titer/rules.conf || test -e /etc/titer/rules.conf.rpmsave'
check "changed example kept" sh -c 'test -e /etc/titer/examples/elite.conf || test -e /etc/titer/examples/elite.conf.rpmsave'
[ "$kind" = deb ] || check "unchanged examples removed (rpm)" test ! -e /etc/titer/examples/forward.conf
# (the RPM's .rpmsave files go, so that the later checks see the files of the packages only)
rm -f /etc/titer/*.rpmsave /etc/titer/examples/*.rpmsave
if [ "$kind" = deb ]; then
    check "purge" purge
    check "purge removes the package's configuration" sh -c 'test ! -e /etc/titer/titer.conf && test ! -e /etc/titer/rules.conf'
    check "purge removes the examples" test ! -e /etc/titer/examples
    check "purge keeps a configuration made by hand (an instance's)" test -e /etc/titer/second.conf
    check "purge removes /var/lib/titer" test ! -e /var/lib/titer
    check "titer-doc stays after the removal of titer (no dependency)" sh -c 'ls /usr/share/doc/titer/docs/INSTALL.md*'
    check "purge titer-doc" sh -c 'DEBIAN_FRONTEND=noninteractive apt-get -qq -y purge titer-doc'
    check "nothing left in /usr/share/doc/titer" test ! -e /usr/share/doc/titer
fi

exit $fail
