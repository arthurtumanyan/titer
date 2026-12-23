#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
# make install-monitoring, install-monitoring-systemd and install-monitoring-openrc (the files of the package
# titer-monitoring) into a scratch directory as PREFIX and SYSCONFDIR, other directories than the packages': every file where the
# package has it, the paths of the command, units, scripts and configuration rewritten to those directories,
# an edited configuration file kept by a second installation, the YAML files parse; the installed command:
# usage (setup-repo in it), enable and setup-repo refused for a user other than root, status 3 with nothing running, and exec runs the server
# with the addresses of titer-monitoring.conf (refusing a value that is not ADDRESS:PORT).
# Exit 77 (skipped) without make.
# proves: F-PKG-MONITORING
command -v make > /dev/null 2>&1 || exit 77
top=$(cd "$(dirname "$0")/../.." && pwd)
tmp=$(mktemp -d) || exit 1
trap 'rm -rf "$tmp"' EXIT
fail=0
ok() { echo "ok   $*"; }
no() { echo "FAIL $*"; fail=1; }

# the installation itself in $d/opt/t (no DESTDIR: the installed command reads its configuration there)
d=$tmp/root
P=$d/opt/t
inst() {
    make -s -C "$top" install-monitoring install-monitoring-systemd install-monitoring-openrc PREFIX="$P" \
        SYSCONFDIR="$P/etc" UNITDIR="$P/units" SYSUSERSDIR="$P/sysusers" MANDIR="$P/man" > "$tmp/make.out" 2>&1
}
inst || { cat "$tmp/make.out"; no "make install-monitoring"; exit 1; }
E=$P/etc/titer-monitoring
want="opt/t/sbin/titer-monitoring opt/t/man/man8/titer-monitoring.8 opt/t/share/titer-monitoring/dashboards/titer.json
opt/t/etc/titer-monitoring/titer-monitoring.conf opt/t/etc/titer-monitoring/prometheus.yml opt/t/etc/titer-monitoring/alerts.yml
opt/t/etc/titer-monitoring/grafana.ini opt/t/etc/titer-monitoring/grafana/provisioning/datasources/prometheus.yml
opt/t/etc/titer-monitoring/grafana/provisioning/dashboards/titer.yml opt/t/units/titer-prometheus.service
opt/t/units/titer-grafana.service opt/t/units/titer-monitoring.target opt/t/sysusers/titer-monitoring.conf
opt/t/etc/init.d/titer-prometheus opt/t/etc/init.d/titer-grafana"
(cd "$d" && find . -type f | sed 's,^\./,,' | sort) > "$tmp/got"
printf '%s\n' $want | sort > "$tmp/want"
if cmp -s "$tmp/got" "$tmp/want"; then ok "install-monitoring: the $(grep -c . "$tmp/want") files of the package, no other"
else no "install-monitoring: the files differ"; diff "$tmp/want" "$tmp/got"; fi
if [ -x "$d/opt/t/sbin/titer-monitoring" ] && [ -x "$d/opt/t/etc/init.d/titer-prometheus" ] \
        && [ "$(ls -l "$E/prometheus.yml" | cut -c1-10)" = -rw-r--r-- ]; then ok "the command and the OpenRC scripts executable, the configuration 0644"
else no "modes of the installed files"; fi
# no path of the packages' layout is left where the directories are others
if grep -rlE '(^|[^t])(/usr/sbin/titer-monitoring|/etc/titer-monitoring|/usr/share/titer-monitoring|/etc/titer/)' "$d" \
        | grep -v '/man8/' > "$tmp/left"; then
    no "paths of the default layout left in: $(paste -sd' ' "$tmp/left")"
else ok "every path rewritten to SBINDIR, SYSCONFDIR and PREFIX"; fi
if grep -qxF "ExecStart=$P/sbin/titer-monitoring exec prometheus" "$P/units/titer-prometheus.service" \
        && grep -qxF "command=\"$P/sbin/titer-monitoring\"" "$P/etc/init.d/titer-grafana" \
        && grep -qF "password_file: $P/etc/titer-monitoring/titer.password" "$E/prometheus.yml" \
        && grep -q "path: /var/lib/titer-monitoring/grafana/dashboards" "$E/grafana/provisioning/dashboards/titer.yml" \
        && grep -q "^TITER_CONF=$P/etc/titer/titer.conf\$" "$d/opt/t/sbin/titer-monitoring"; then
    ok "the units, scripts, scrape configuration and command name the installed paths"
else no "an installed file names another path"; fi
if cmp -s "$d/opt/t/share/titer-monitoring/dashboards/titer.json" "$top/packaging/monitoring/grafana/dashboards/${dsrc:-titer.json}" \
        && cmp -s "$E/alerts.yml" "$top/packaging/monitoring/${asrc:-alerts.yml}"; then ok "the dashboard and the alert rules of the source tree"
else no "the dashboard or the alert rules differ from the source tree"; fi
if python3 -c 'import yaml' 2> /dev/null; then
    if python3 -c 'import sys, yaml
for f in sys.argv[1:]: yaml.safe_load(open(f))' "$E/prometheus.yml" "$E/alerts.yml" "$E"/grafana/provisioning/*/*.yml; then
        ok "the YAML files parse"
    else no "a YAML file does not parse"; fi
fi
# a second installation (an upgrade of a make install) keeps an edited configuration file
echo '# edited' >> "$E/titer-monitoring.conf"
inst && tail -n 1 "$E/titer-monitoring.conf" | grep -qx '# edited' && ok "a second installation keeps the edited titer-monitoring.conf" \
    || no "a second installation replaced the edited titer-monitoring.conf"

# the command, run from the scratch tree (its configuration is $E)
tm=$P/sbin/titer-monitoring
sh "$tm" > /dev/null 2>&1; [ $? = 2 ] && ok "no command: usage, exit 2" || no "no command: not exit 2"
sh "$tm" bogus > /dev/null 2>&1; [ $? = 2 ] && ok "an unknown command: exit 2" || no "an unknown command: not exit 2"
if [ "$(id -u)" != 0 ]; then
    out=$(sh "$tm" enable 2>&1); r=$?
    [ $r = 1 ] && echo "$out" | grep -q 'enable needs root' && ok "enable refused for a user other than root" || no "enable as a user other than root (exit $r)"
fi
if [ "$(id -u)" != 0 ]; then
    out=$(sh "$tm" setup-repo 2>&1); r=$?
    [ $r = 1 ] && echo "$out" | grep -q 'setup-repo needs root' && ok "setup-repo refused for a user other than root" || no "setup-repo as a user other than root (exit $r)"
fi
sh "$tm" 2>&1 | grep -q 'enable|disable|status|setup-repo' && ok "the usage names setup-repo" || no "the usage does not name setup-repo"
# status asks the init system: a stand-in systemctl and rc-service that have neither service running, so that
# services of an installed titer-monitoring on this machine do not count
mkdir -p "$tmp/stopped"
printf '#!/bin/sh\nexit 3\n' > "$tmp/stopped/systemctl"; cp "$tmp/stopped/systemctl" "$tmp/stopped/rc-service"
printf '#!/bin/sh\nexit 0\n' > "$tmp/stopped/rc-update"
chmod +x "$tmp/stopped/systemctl" "$tmp/stopped/rc-service" "$tmp/stopped/rc-update"
out=$(PATH=$tmp/stopped:$PATH sh "$tm" status 2>&1); r=$?
[ $r = 3 ] && echo "$out" | grep -q '^titer-prometheus *inactive' && ok "status: 3 while nothing runs" || no "status with nothing running (exit $r): $out"
# exec: stand-ins for prometheus and grafana print what they were given
mkdir -p "$tmp/bin"
printf '#!/bin/sh\nprintf "%%s\\n" "$@"\n' > "$tmp/bin/prometheus"
printf '#!/bin/sh\necho "addr=$GF_SERVER_HTTP_ADDR port=$GF_SERVER_HTTP_PORT url=$TITER_PROMETHEUS_URL"\nprintf "%%s\\n" "$@"\n' > "$tmp/bin/grafana"
chmod +x "$tmp/bin/prometheus" "$tmp/bin/grafana"
printf 'PROMETHEUS_LISTEN=127.0.0.1:19095\nGRAFANA_LISTEN=[::1]:13000\nPROMETHEUS_RETENTION=30d\n' >> "$E/titer-monitoring.conf"
echo "DASHBOARD_DIR=$tmp/dash" >> "$E/titer-monitoring.conf"
out=$(PATH=$tmp/bin:$PATH sh "$tm" exec prometheus 2>&1)
if echo "$out" | grep -qx -- '--web.listen-address=127.0.0.1:19095' && echo "$out" | grep -qx -- '--storage.tsdb.retention.time=30d' \
        && echo "$out" | grep -qx -- "--config.file=$E/prometheus.yml" \
        && echo "$out" | grep -qx -- '--storage.tsdb.path=/var/lib/titer-monitoring/prometheus'; then
    ok "exec prometheus: the address, retention, configuration and data of titer-monitoring.conf"
else no "exec prometheus: $out"; fi
out=$(PATH=$tmp/bin:$PATH sh "$tm" exec grafana 2>&1)
if echo "$out" | grep -qx 'addr=::1 port=13000 url=http://127.0.0.1:19095' && echo "$out" | grep -qx -- '--config' \
        && echo "$out" | grep -qx "$E/grafana.ini" && echo "$out" | head -2 | tail -1 | grep -qx server; then
    ok "exec grafana: server with grafana.ini, its address and the data source's URL from titer-monitoring.conf"
else no "exec grafana: $out"; fi
# Grafana's home page is the dashboard exec grafana writes, not the package's file
grep -qx 'default_home_dashboard_path = /var/lib/titer-monitoring/grafana/dashboards/titer.json' "$E/grafana.ini" \
    && ok "grafana.ini: the home page is the dashboard exec grafana writes" || no "grafana.ini: the home page is another file"
# exec grafana writes the dashboard of the package into DASHBOARD_DIR
S=$P/share/titer-monitoring/dashboards
PATH=$tmp/bin:$PATH sh "$tm" exec grafana > /dev/null 2>&1
cmp -s "$tmp/dash/titer.json" "$S/titer.json" && ok "exec grafana: the dashboard of the package" \
    || no "exec grafana: not the dashboard of the package"
echo 'PROMETHEUS_LISTEN="127.0.0.1:9095 --web.enable-admin-api"' >> "$E/titer-monitoring.conf"
out=$(PATH=$tmp/bin:$PATH sh "$tm" exec prometheus 2>&1); r=$?
[ $r = 1 ] && echo "$out" | grep -q 'is not ADDRESS:PORT' && ! echo "$out" | grep -q 'enable-admin-api$' \
    && ok "exec refuses a PROMETHEUS_LISTEN that is not ADDRESS:PORT (an added option)" || no "exec with a PROMETHEUS_LISTEN holding an option (exit $r): $out"

echo "test_monitoring_pkg: $([ $fail = 0 ] && echo 'all passed' || echo failed)"
exit $fail
