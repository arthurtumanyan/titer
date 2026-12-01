#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
# Runs as root inside a container whose init is systemd or OpenRC (packaging/docker-test.sh), with the packages
# built for that image in /out. Installs titer and titer-monitoring with Prometheus and Grafana as the
# distribution has them (Debian and Ubuntu: Grafana from Grafana's APT repository, added by titer-monitoring
# setup-repo, which refuses a key without the pinned fingerprint), and checks what titer-monitoring(8), docs/INSTALL.md "titer-monitoring" and handbook chapter 17
# promise: nothing started by the installation, titer-monitoring enable writes the logins and starts both
# services on loopback, Prometheus scrapes titer (target up) with the alert rules, Grafana serves the titer
# dashboard and queries Prometheus through its data source, a wrong password shows as a target down, edits of
# the configuration survive an upgrade, which restarts the running services (new process ids, the edited
# configuration in use) and leaves stopped ones stopped, disable and the removal stop both services, the removal
# takes out the login enable added and keeps one the administrator wrote, the purge removes the passwords and
# data. Prints "ok" and "FAIL" lines; every wait is bounded.
# proves: F-PKG-MONITORING F-LICENCES
set -u
fail=0
ok()  { printf 'ok   %s\n' "$1"; }
bad() { printf 'FAIL %s\n' "$1"; fail=1; }
check() { name=$1; shift; if "$@" > /dev/null 2>&1; then ok "$name"; else bad "$name"; fi; }
# waits up to $1 tenths of a second for a command to succeed
wait_for() { n=$1; shift; i=0; until "$@" > /dev/null 2>&1; do i=$((i + 1)); [ $i -lt "$n" ] || return 1; sleep 0.1; done; }

E=/etc/titer-monitoring
if [ -d /run/systemd/system ]; then init=systemd; else init=openrc; fi
if command -v apk > /dev/null 2>&1; then
    kind=apk
    version=$(sed -n 's/^pkgver=//p' /src/packaging/alpine/APKBUILD)
    pkgs="/out/titer-$version-r0.apk /out/titer-openrc-$version-r0.apk /out/titer-monitoring-$version-r0.apk"
    cp /out/*.rsa.pub /etc/apk/keys/
    # shellcheck disable=SC2086
    install() { apk add -q $pkgs; }
    # an upgrade: r0 to r1 of the same build (made by the build for this test), then back
    upgrade() {
        if apk list -I titer-monitoring 2> /dev/null | grep -q -- "-$version-r0 "; then apk add -q /out/titer-monitoring-$version-r1.apk
        else apk add -q /out/titer-monitoring-$version-r0.apk; fi
    }
    remove() { apk del -q titer-monitoring; }
    purge() { true; }
    filelist() { apk info -qL titer-monitoring | sed 's,^,/,'; }
    deps() { apk info -qR titer-monitoring; }
elif command -v dpkg > /dev/null 2>&1; then
    kind=deb
    pkgs="$(ls /out/titer_*.deb | head -1) $(ls /out/titer-monitoring_*.deb | head -1)"
    rm -f /etc/dpkg/dpkg.cfg.d/excludes /etc/dpkg/dpkg.cfg.d/docker /usr/sbin/policy-rc.d
    # shellcheck disable=SC2086
    install() { DEBIAN_FRONTEND=noninteractive apt-get -qq -y install $pkgs; }
    # an upgrade: the package installed again (postinst configure with the version before)
    upgrade() { DEBIAN_FRONTEND=noninteractive apt-get -qq -y install --reinstall "${pkgs#* }"; }
    remove() { DEBIAN_FRONTEND=noninteractive apt-get -qq -y remove titer-monitoring; }
    purge() { DEBIAN_FRONTEND=noninteractive apt-get -qq -y purge titer-monitoring; }
    filelist() { dpkg -L titer-monitoring; }
    deps() { dpkg-query -W -f='${Depends}, ${Recommends}\n' titer-monitoring | tr ',' '\n' | sed 's/^ *//; s/ .*//'; }
    conffiles() { dpkg-query -W -f='${Conffiles}\n' titer-monitoring | awk '{ print $1 }'; }
else
    kind=rpm
    pkgs="$(ls /out/titer-[0-9]*.rpm | grep -v '\.src\.rpm$' | head -1) $(ls /out/titer-monitoring-[0-9]*.noarch.rpm | head -1)"
    # shellcheck disable=SC2086
    install() { dnf -y -q --setopt=tsflags= install $pkgs; }
    # an upgrade: the package installed again (%postun with 1)
    upgrade() { dnf -y -q --setopt=tsflags= reinstall "${pkgs#* }"; }
    remove() { dnf -y -q remove titer-monitoring; }
    purge() { true; }
    filelist() { rpm -ql titer-monitoring; }
    deps() { { rpm -q --requires titer-monitoring; rpm -q --recommends titer-monitoring; } | sed 's/ .*//'; }
    conffiles() { rpm -qc titer-monitoring; }
fi
echo "packages: $pkgs ($init)"
# the process ids of both servers
pids() {
    if [ $init = systemd ]; then
        echo "$(systemctl show -p MainPID --value titer-prometheus.service) $(systemctl show -p MainPID --value titer-grafana.service)"
    else echo "$(cat /run/titer-prometheus.pid 2> /dev/null) $(cat /run/titer-grafana.pid 2> /dev/null)"; fi
}
titer_restart() {
    if [ $init = systemd ]; then systemctl restart titer.service && systemctl -q is-active titer.service
    else rc-service -q titer restart && rc-service -q titer status; fi
}

# ---- installation: Prometheus and Grafana from the distribution, with the package's dependencies
# (the RHEL rebuilds: Prometheus from EPEL, Grafana from AppStream; docs/INSTALL.md "titer-monitoring")
if [ $kind = rpm ] && ! grep -q '^ID=fedora' /etc/os-release; then
    check "EPEL (dnf install epel-release)" dnf -y -q install epel-release
fi
[ $kind != apk ] || apk add -q curl > /dev/null
check "install titer and titer-monitoring ($kind)" install
if [ $kind = deb ]; then
    # Grafana from Grafana's APT repository by titer-monitoring setup-repo (docs/INSTALL.md "titer-monitoring"):
    # first a pinned fingerprint the key does not have, refused with nothing written, then the right one
    cp $E/titer-monitoring.conf /tmp/mon.conf
    echo 'GRAFANA_APT_KEY_FPR=0000000000000000000000000000000000000000' >> $E/titer-monitoring.conf
    check "setup-repo with another fingerprint pinned: refused, no key or source written" sh -c 'titer-monitoring setup-repo > /tmp/setup.out 2>&1; r=$?; cat /tmp/setup.out; [ $r = 1 ] && grep -q "is not the key 0000" /tmp/setup.out && test ! -e /etc/apt/keyrings/grafana.gpg && test ! -e /etc/apt/sources.list.d/grafana.list'
    cp /tmp/mon.conf $E/titer-monitoring.conf
    check "setup-repo as a user other than root is refused" sh -c 'su -s /bin/sh nobody -c "titer-monitoring setup-repo" 2>&1 | grep -q "setup-repo needs root"'
    check "titer-monitoring setup-repo" sh -c 'titer-monitoring setup-repo > /tmp/setup.out 2>&1; r=$?; tail -n 3 /tmp/setup.out; [ $r = 0 ]'
    check "setup-repo: the key, binary, with the pinned fingerprint" sh -c 'd=$(mktemp -d); GNUPGHOME=$d gpg --batch --show-keys --with-colons /etc/apt/keyrings/grafana.gpg 2> /dev/null | grep -q "^fpr:*B53AE77BADB630A683046005963FA27710458545:"; r=$?; rm -rf "$d"; [ $r = 0 ] && ! grep -q "BEGIN PGP" /etc/apt/keyrings/grafana.gpg'
    check "setup-repo: the source restricted to the key (signed-by)" grep -qx 'deb \[signed-by=/etc/apt/keyrings/grafana.gpg\] https://apt.grafana.com stable main' /etc/apt/sources.list.d/grafana.list
    check "setup-repo: grafana installed from Grafana's repository" sh -c 'apt-cache policy grafana | grep -q "\*\*\*" && apt-cache policy grafana | grep -q apt.grafana.com'
    check "setup-repo again: nothing to do" sh -c 'titer-monitoring setup-repo 2>&1 | grep -q "nothing to do"'
else
    check "setup-repo with prometheus and grafana from the distribution: nothing to do" sh -c 'titer-monitoring setup-repo 2>&1 | grep -q "nothing to do"'
fi
# titer's licence with the package (deb: its copyright file, the licence as the last paragraph)
if [ "$kind" = deb ]; then
    check "titer-monitoring: copyright with the licence" sh -c "sed -e 's/^ \\.\$//' -e 's/^ //' /usr/share/doc/titer-monitoring/copyright | tail -n \$(wc -l < /src/LICENSE) | cmp -s - /src/LICENSE"
else
    check "titer-monitoring: /usr/share/licenses/titer-monitoring/LICENSE is LICENSE" cmp -s /usr/share/licenses/titer-monitoring/LICENSE /src/LICENSE
fi
deps > /tmp/mon.deps 2> /dev/null
# (apk: on titer-bin, the virtual package of the titer binary)
dep=titer; [ "$kind" != apk ] || dep=titer-bin
check "titer-monitoring depends on $dep" grep -qx $dep /tmp/mon.deps
check "prometheus installed with it" sh -c 'command -v prometheus'
check "grafana installed with it" sh -c 'command -v grafana || test -x /usr/share/grafana/bin/grafana'
check "user titer-monitoring exists" getent passwd titer-monitoring
check "user titer-monitoring has no login shell" sh -c 'getent passwd titer-monitoring | grep -q -e nologin -e /bin/false'
files="/usr/sbin/titer-monitoring $E/titer-monitoring.conf $E/prometheus.yml $E/alerts.yml $E/grafana.ini
$E/grafana/provisioning/datasources/prometheus.yml $E/grafana/provisioning/dashboards/titer.yml
/usr/share/titer-monitoring/dashboards/titer.json"
case $init in
    systemd) files="$files /usr/lib/systemd/system/titer-prometheus.service /usr/lib/systemd/system/titer-grafana.service
/usr/lib/systemd/system/titer-monitoring.target /usr/lib/sysusers.d/titer-monitoring.conf" ;;
    openrc) files="$files /etc/init.d/titer-prometheus /etc/init.d/titer-grafana" ;;
esac
filelist > /tmp/mon.files 2> /dev/null
for f in $files; do
    # (Debian 12 has the units in /lib/systemd/system; Fedora 42 and later the programs in /usr/bin, /usr/sbin a link)
    g=$f; [ -e "$g" ] || g=${f#/usr}
    l=$g; [ ! -L /usr/sbin ] || l=$(echo "$g" | sed 's,^/usr/sbin/,/usr/bin/,')
    # (Debian 12 lists the units at /lib/systemd/system, the same directory on a merged /usr)
    check "installed $g, of the package" sh -c "test -e '$g' && grep -qx -e '$l' -e '${l#/usr}' /tmp/mon.files"
done
dsrc=titer.json asrc=alerts.yml
check "the dashboard is the one of the source tree" cmp -s /usr/share/titer-monitoring/dashboards/titer.json /src/packaging/monitoring/grafana/dashboards/$dsrc
check "the alert rules are those of the source tree" cmp -s $E/alerts.yml /src/packaging/monitoring/$asrc
if [ $kind != apk ]; then
    conffiles > /tmp/mon.conffiles
    check "the files of $E are configuration files of the package" sh -c "for f in titer-monitoring.conf prometheus.yml alerts.yml grafana.ini grafana/provisioning/datasources/prometheus.yml grafana/provisioning/dashboards/titer.yml; do grep -qx '$E/'\$f /tmp/mon.conffiles || exit 1; done"
fi
# (Alpine: the manual pages are in titer-doc)
[ $kind = apk ] || check "man page installed" sh -c 'ls /usr/share/man/man8/titer-monitoring.8*'
if command -v promtool > /dev/null 2>&1; then
    check "promtool accepts the scrape configuration with its rules" sh -c ": > $E/titer.password; promtool check config $E/prometheus.yml; r=\$?; rm -f $E/titer.password; exit \$r"
else
    echo "skip promtool check config: no promtool in the distribution's prometheus"
fi

# ---- nothing runs before titer-monitoring enable
check "titer-prometheus not running after the installation" sh -c "! $( [ $init = systemd ] && echo 'systemctl -q is-active titer-prometheus.service' || echo 'rc-service -q titer-prometheus status' )"
check "titer-grafana not running after the installation" sh -c "! $( [ $init = systemd ] && echo 'systemctl -q is-active titer-grafana.service' || echo 'rc-service -q titer-grafana status' )"
if [ $init = systemd ]; then
    check "titer-monitoring.target not enabled after the installation" sh -c '! systemctl -q is-enabled titer-monitoring.target'
else
    check "titer-prometheus, titer-grafana in no runlevel after the installation" sh -c '! rc-update show default | grep -qw -e titer-prometheus -e titer-grafana'
fi
check "titer-monitoring status: 3, nothing runs" sh -c 'titer-monitoring status; [ $? = 3 ]'
# (Fedora's and the RHEL rebuilds' images have no su: util-linux)
command -v su > /dev/null 2>&1 || [ $kind != rpm ] || dnf -y -q install util-linux > /dev/null 2>&1
check "titer-monitoring enable as a user other than root is refused" sh -c 'su -s /bin/sh nobody -c "titer-monitoring enable" 2>&1 | grep -q "enable needs root"'

# ---- titer with its admin endpoint (the two lines of titer.conf), then enable
if [ $init = openrc ]; then rc-update -q add titer default; rc-service -q titer start; fi
sed -i 's|^#   admin 127.0.0.1:9180$|admin 127.0.0.1:9180|; s|^#   admin_users |admin_users |' /etc/titer/titer.conf
check "titer.conf with admin and admin_users" sh -c 'grep -qx "admin 127.0.0.1:9180" /etc/titer/titer.conf && grep -q "^admin_users /etc/titer/admin.users" /etc/titer/titer.conf'
check "titer-monitoring enable" sh -c 'titer-monitoring enable > /tmp/enable.out 2>&1'
cat /tmp/enable.out
check "enable: the login prometheus added to admin.users" sh -c 'test "$(grep -c "^prometheus:[0-9a-f]\{48\}$" /etc/titer/admin.users)" = 1'
check "enable: admin.users made for titer, mode 0600" sh -c 'test "$(stat -c "%U %a" /etc/titer/admin.users)" = "titer 600"'
check "enable: titer.password holds the login's password" sh -c 'test "$(cat '$E'/titer.password)" = "$(sed -n "s/^prometheus://p" /etc/titer/admin.users)"'
check "enable: titer.password mode 0640, group titer-monitoring" sh -c 'test "$(stat -c "%U %G %a" '$E'/titer.password)" = "root titer-monitoring 640"'
check "enable: Grafana's admin password, mode 0640" sh -c 'grep -qx "[0-9a-f]\{48\}" '$E'/grafana-admin.password && test "$(stat -c "%G %a" '$E'/grafana-admin.password)" = "titer-monitoring 640"'
check "titer restarted with its admin endpoint" titer_restart
if [ $init = systemd ]; then
    check "titer-monitoring.target enabled" systemctl -q is-enabled titer-monitoring.target
    check "titer-prometheus runs as titer-monitoring" sh -c 'p=$(systemctl show -p MainPID --value titer-prometheus.service); test "$(ps -o user= -p $p)" = titer-monitoring && test "$(cat /proc/$p/comm)" = prometheus'
    check "titer-grafana runs as titer-monitoring" sh -c 'p=$(systemctl show -p MainPID --value titer-grafana.service); test "$(ps -o user= -p $p)" = titer-monitoring'
else
    check "titer-prometheus, titer-grafana in the runlevel default" sh -c 'rc-update show default | grep -qw titer-prometheus && rc-update show default | grep -qw titer-grafana'
    check "titer-prometheus runs as titer-monitoring" sh -c 'test "$(ps -o user= -p "$(cat /run/titer-prometheus.pid)")" = titer-monitoring'
fi
check "Prometheus answers on 127.0.0.1:9095 (bounded: 60 s)" wait_for 600 curl -fsS http://127.0.0.1:9095/-/ready
check "Prometheus scrapes titer: target up (bounded: 60 s)" wait_for 600 sh -c 'curl -fsS http://127.0.0.1:9095/api/v1/targets | grep -q "\"health\":\"up\""'
check "titer-monitoring status: 0, the target up" sh -c 'titer-monitoring status > /tmp/status.out; r=$?; cat /tmp/status.out; [ $r = 0 ] && grep -q "^titer target *up" /tmp/status.out'
cat /tmp/status.out
check "Prometheus has titer's samples" sh -c 'curl -fsS "http://127.0.0.1:9095/api/v1/query?query=titer_connections_accepted_total" | grep -q "\"job\":\"titer\""'
check "Prometheus loaded the alert rules (TiterDown)" sh -c 'curl -fsS http://127.0.0.1:9095/api/v1/rules | grep -q "\"name\":\"TiterDown\""'
check "Grafana answers on 127.0.0.1:3000 (bounded: 120 s)" wait_for 1200 sh -c 'curl -fsS http://127.0.0.1:3000/api/health | grep -q "\"database\": *\"ok\""'
netrc=$(mktemp)
printf 'machine 127.0.0.1 login admin password %s\n' "$(cat $E/grafana-admin.password)" > "$netrc"
check "Grafana without a login: 401" sh -c 'test "$(curl -sS -o /dev/null -w "%{http_code}" http://127.0.0.1:3000/api/search)" = 401'
check "Grafana serves the titer dashboard (bounded: 60 s)" wait_for 600 sh -c "curl -fsS --netrc-file $netrc 'http://127.0.0.1:3000/api/search?query=titer' | grep -q '\"type\":\"dash-db\"'"
uid=$(python3 -c 'import json; print(json.load(open("/src/packaging/monitoring/grafana/dashboards/titer.json"))["uid"])' 2> /dev/null \
    || sed -n 's/^  "uid": "\(.*\)",$/\1/p' /src/packaging/monitoring/grafana/dashboards/titer.json)
check "Grafana: the dashboard by its uid ($uid), with its panels (bounded: 30 s)" wait_for 300 sh -c "curl -fsS --netrc-file $netrc http://127.0.0.1:3000/api/dashboards/uid/$uid | grep -q '\"panels\"'"
check "Grafana's data source reaches Prometheus: up{job=titer} = 1 (bounded: 30 s)" wait_for 300 sh -c "curl -fsS --netrc-file $netrc -G --data-urlencode 'query=up{job=\"titer\"}' http://127.0.0.1:3000/api/datasources/proxy/uid/prometheus/api/v1/query | grep -q '\"value\":\[[0-9.]*,\"1\"\]'"
# the container's own address: the line of its host name in the /etc/hosts Docker writes
ip=$(awk -v h="$(cat /proc/sys/kernel/hostname)" '$2 == h && $1 !~ /^127\./ && $1 !~ /:/ { print $1; exit }' /etc/hosts)
if [ -n "$ip" ]; then
    check "Prometheus not on $ip (loopback only)" sh -c "! curl -sS -m 2 -o /dev/null http://$ip:9095/-/ready"
    check "Grafana not on $ip (loopback only)" sh -c "! curl -sS -m 2 -o /dev/null http://$ip:3000/api/health"
else
    bad "no address other than loopback to check the listeners against"
fi

# ---- Debian and Ubuntu: the service of the package prometheus runs beside it on 9090 until it is stopped
if [ $kind = deb ]; then
    check "Debian's prometheus.service runs on 9090 beside titer-prometheus" sh -c 'systemctl -q is-active prometheus.service && curl -fsS http://127.0.0.1:9090/-/ready'
    check "systemctl disable --now prometheus" systemctl disable -q --now prometheus.service
    check "... titer-monitoring status still 0" sh -c 'titer-monitoring status > /dev/null'
fi

# ---- a wrong password: the target goes down, status says so; enable again puts the right one back
echo wrong > $E/titer.password
check "a wrong password: the target down (bounded: 60 s)" wait_for 600 sh -c 'curl -fsS http://127.0.0.1:9095/api/v1/targets | grep -q "\"health\":\"down\""'
check "titer-monitoring status: 1 with the target down" sh -c 'titer-monitoring status > /tmp/status.out; [ $? = 1 ] && grep -q "^titer target *down" /tmp/status.out'
pw=$(sed -n 's/^prometheus://p' /etc/titer/admin.users)
check "enable again" sh -c 'titer-monitoring enable > /dev/null 2>&1'
check "enable again: the same login, not a second one" sh -c 'test "$(grep -c "^prometheus:" /etc/titer/admin.users)" = 1 && test "$(sed -n "s/^prometheus://p" /etc/titer/admin.users)" = "'"$pw"'"'
check "enable again: the target up (bounded: 60 s)" wait_for 600 sh -c 'curl -fsS http://127.0.0.1:9095/api/v1/targets | grep -q "\"health\":\"up\""'

# ---- an upgrade keeps edits of the configuration and restarts the running services, which read them
echo '# kept' >> $E/titer-monitoring.conf
sed -i 's/^  scrape_interval: 15s$/  scrape_interval: 10s/' $E/prometheus.yml
before=$(pids)
check "upgrade of titer-monitoring ($kind)" upgrade
[ $kind != apk ] || check "upgrade: r1 installed" sh -c "apk list -I titer-monitoring | grep -q -- '-$version-r1 '"
check "upgrade: the edit of titer-monitoring.conf kept" sh -c "tail -n 1 $E/titer-monitoring.conf | grep -qx '# kept'"
check "upgrade: the edit of prometheus.yml kept" grep -q '^  scrape_interval: 10s$' $E/prometheus.yml
check "upgrade: the passwords kept" sh -c "test -s $E/titer.password && test -s $E/grafana-admin.password"
after=$(pids)
echo "process ids before the upgrade: $before, after: $after"
check "upgrade: both running services restarted (new process ids)" sh -c "set -- $before $after; [ \$# = 4 ] && [ \$1 != \$3 ] && [ \$2 != \$4 ] && [ \$3 != 0 ] && [ \$4 != 0 ]"
check "upgrade: Prometheus runs with the edited prometheus.yml (scrape_interval 10s) (bounded: 60 s)" wait_for 600 sh -c 'curl -fsS http://127.0.0.1:9095/api/v1/status/config | grep -q "scrape_interval: 10s"'
check "upgrade: the target up again (bounded: 60 s)" wait_for 600 sh -c 'curl -fsS http://127.0.0.1:9095/api/v1/targets | grep -q "\"health\":\"up\""'
check "upgrade: Grafana answers again (bounded: 120 s)" wait_for 1200 sh -c "curl -fsS --netrc-file $netrc 'http://127.0.0.1:3000/api/search?query=titer' | grep -q '\"type\":\"dash-db\"'"

# ---- disable, then the removal of a running titer-monitoring
check "titer-monitoring disable" titer-monitoring disable
check "disable: titer-prometheus stopped" sh -c "! $( [ $init = systemd ] && echo 'systemctl -q is-active titer-prometheus.service' || echo 'rc-service -q titer-prometheus status' )"
check "disable: titer-grafana stopped" sh -c "! $( [ $init = systemd ] && echo 'systemctl -q is-active titer-grafana.service' || echo 'rc-service -q titer-grafana status' )"
if [ $init = systemd ]; then
    check "disable: titer-monitoring.target not enabled" sh -c '! systemctl -q is-enabled titer-monitoring.target'
else
    check "disable: in no runlevel" sh -c '! rc-update show default | grep -qw -e titer-prometheus -e titer-grafana'
fi
check "titer-monitoring status: 3 after disable" sh -c 'titer-monitoring status > /dev/null; [ $? = 3 ]'
check "upgrade while stopped" upgrade
check "upgrade while stopped: both stay stopped" sh -c 'titer-monitoring status > /dev/null; [ $? = 3 ]'
check "enable once more" sh -c 'titer-monitoring enable > /dev/null 2>&1'
check "Prometheus answers again (bounded: 60 s)" wait_for 600 curl -fsS http://127.0.0.1:9095/-/ready
check "the marker of the login enable added names admin.users" grep -qx /etc/titer/admin.users $E/login-added
check "removal of titer-monitoring" remove
check "removal: the login prometheus that enable added is gone from admin.users" sh -c '! grep -q "^prometheus:" /etc/titer/admin.users'
check "removal: admin.users still titer's, mode 0600" sh -c 'test "$(stat -c "%U %a" /etc/titer/admin.users)" = "titer 600"'
check "removal: the marker gone" test ! -e $E/login-added
check "removal: no prometheus or grafana process of titer-monitoring left (bounded: 30 s)" wait_for 300 sh -c '! pgrep -u titer-monitoring'
check "removal: the command is gone" sh -c '! command -v titer-monitoring'
check "titer still runs" sh -c "$( [ $init = systemd ] && echo 'systemctl -q is-active titer.service' || echo 'rc-service -q titer status' )"
# a login the administrator wrote stays at the removal
echo 'prometheus:written-by-the-administrator' >> /etc/titer/admin.users
check "install titer-monitoring again" install
check "enable with the administrator's login" sh -c 'titer-monitoring enable > /dev/null 2>&1'
check "enable took the administrator's login: no marker, the password copied" sh -c "test ! -e $E/login-added && test \"\$(cat $E/titer.password)\" = written-by-the-administrator"
check "removal again" remove
check "removal: the administrator's login stays" grep -qx 'prometheus:written-by-the-administrator' /etc/titer/admin.users
check "removal: no process of titer-monitoring left (bounded: 30 s)" wait_for 300 sh -c '! pgrep -u titer-monitoring'
if [ $kind = deb ]; then
    check "purge of titer-monitoring" purge
    check "purge: passwords and data removed" sh -c "! ls $E/titer.password $E/grafana-admin.password /var/lib/titer-monitoring"
fi
rm -f "$netrc"
echo "test-installed-monitoring: $([ $fail = 0 ] && echo 'all passed' || echo failed)"
exit $fail
