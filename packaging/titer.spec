# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
# Fedora / RHEL / CentOS Stream package (docs/INSTALL.md). The build follows the distribution's defaults: the flags
# of %%{optflags} and %%{build_ldflags} (debug information, hardening, build ID), nothing stripped by the spec or by
# make install; rpm's own post-install step moves the debug information into titer-debuginfo and the sources it
# names into titer-debugsource, and leaves the installed binary without it.
Name:           titer
Version:        1.1.2
Release:        1%{?dist}
Summary:        Hostname-aware traffic router and proxy that never decrypts
License:        AGPL-3.0-only
URL:            https://titer.network
Source0:        titer-%{version}.tar.gz

BuildRequires:  gcc
BuildRequires:  make
BuildRequires:  python3
# the documentation tests of make test: the monitoring files parse, systemd-analyze verify accepts the units
BuildRequires:  python3-pyyaml
BuildRequires:  systemd
BuildRequires:  systemd-rpm-macros
# ExecReload= of titer.service, when titer.conf has no admin_socket
Requires:       /usr/bin/kill
# /etc/logrotate.d/titer
Requires:       logrotate
%{?systemd_requires}
%{?sysusers_requires_compat}

%description
titer routes TCP and UDP connections by the name the client asks for:
the SNI and ALPN of a TLS ClientHello, the Host of plain HTTP, the server
name of a QUIC Initial, the JA4 fingerprint, the client network and the
time of day. It relays without decrypting: as a transparent or TPROXY
gateway, an SNI or reverse proxy, an HTTP and SOCKS (5, 4 and 4a) proxy,
a DNS responder and a QUIC router. Rules choose allow, deny, an upstream with
load balancing, another proxy, an interface or a routing mark. Host lists,
rate limits, PROXY protocol, metrics, an access log, binary upgrade
without dropped connections and a seccomp and Landlock sandbox are
included. The binary links only the C library.

titer is free software under the GNU Affero General Public License,
version 3 only (LICENSE).

%package -n titer-monitoring
Summary:        Prometheus and Grafana for titer, started on request
License:        AGPL-3.0-only
BuildArch:      noarch
# a weak dependency: titer-monitoring holds no titer on the machine (the removal of the package that provides titer
# takes neither titer-monitoring with it nor brings another titer in); Prometheus keeps its target, down until a titer
# runs again
Recommends:     titer
Recommends:     prometheus
Recommends:     grafana
%{?systemd_requires}
%{?sysusers_requires_compat}

%description -n titer-monitoring
This package ties titer's admin endpoint to Prometheus and Grafana on the
same machine: a scrape configuration with titer's login, the alert rules,
the Grafana data source and the titer dashboard, and two services of its
own that run them, listening on 127.0.0.1 only, as the user
titer-monitoring. Nothing runs until "titer-monitoring enable".

%prep
%autosetup -n titer-%{version}

%build
%make_build CFLAGS="%{optflags}" LDFLAGS="%{build_ldflags}"

%install
%make_install install-package PREFIX=%{_prefix} SBINDIR=%{_sbindir} MANDIR=%{_mandir} \
    SYSCONFDIR=%{_sysconfdir} DOCDIR=%{_docdir}/titer UNITDIR=%{_unitdir} SYSUSERSDIR=%{_sysusersdir}
install -d %{buildroot}%{_sharedstatedir}/titer %{buildroot}%{_localstatedir}/log/titer
# LICENSE and THIRD-PARTY-NOTICES go to the licence directory (%%license), not twice
rm %{buildroot}%{_docdir}/titer/LICENSE %{buildroot}%{_docdir}/titer/THIRD-PARTY-NOTICES
make install-monitoring install-monitoring-systemd DESTDIR=%{buildroot} PREFIX=%{_prefix} SBINDIR=%{_sbindir} \
    MANDIR=%{_mandir} SYSCONFDIR=%{_sysconfdir} UNITDIR=%{_unitdir} SYSUSERSDIR=%{_sysusersdir}
install -d %{buildroot}%{_sharedstatedir}/titer-monitoring

%check
TITER_TEST_NO_TIMING=1 make test CFLAGS="%{optflags}" LDFLAGS="%{build_ldflags}"

%pre
%if (0%{?fedora} && 0%{?fedora} < 42) || (0%{?rhel} && 0%{?rhel} < 10)
%sysusers_create_compat packaging/systemd/titer.sysusers
%endif
exit 0

%post
%systemd_post titer.service titer.socket
# a firewall of an earlier release that sends connections to a listener port of 1024 or above (a warning in
# 1.0.0-63, refused since): titer system undo --low-port goes over every configuration root's journal records and,
# under the journal's lock, takes back those whose loaded rules send to such a port that no running titer holds, since
# any local user could bind it; decided on root-owned facts (the loaded rules, the kernel's sockets, the executables
# of the processes that hold them), never on names or paths. Exit 0 taken back, 3 nothing to do. A running titer
# keeps its firewall until its next start, whose apply takes it back
titer_lowport() {
    rc=0
    %{_sbindir}/titer system undo --low-port || rc=$?
    [ "$rc" = 0 ] || [ "$rc" = 3 ] ||
        echo "titer: titer system undo --low-port failed; titer system status lists the firewall loaded" >&2
}
if [ $1 -gt 1 ]; then
    titer_lowport
fi

%preun
%systemd_preun titer.service titer.socket
# the instances of titer@.service
if [ $1 -eq 0 ] && [ -d /run/systemd/system ]; then
    systemctl stop 'titer@*.service' || :
fi
# the removal takes back every system change titer recorded (titer(8) "SYSTEM CHANGES"): the services' stop has
# taken back their own runtime ones; changes made without the service go now.
if [ $1 -eq 0 ]; then
    %{_sbindir}/titer system undo || :
fi

%postun
%systemd_postun titer.service titer.socket
# the journal of the system changes (what could not be taken back stays recorded until the erasure)
if [ $1 -eq 0 ]; then
    rm -f %{_sharedstatedir}/titer/changes.json %{_sharedstatedir}/titer/changes.json.lock %{_sharedstatedir}/titer/changes.json.new   # revision 56
    # the records of the unit files the services were started from (their ExecStartPost=)
    rm -rf /run/titer-unit
    # the state and the logs the service made (StateDirectory=, LogsDirectory=: the lists, the licence's state, the
    # access log): the erasure is rpm's only removal step, so it takes them as the purge of the deb does; a changed
    # titer.conf stays as titer.conf.rpmsave
    rm -rf %{_sharedstatedir}/titer %{_localstatedir}/log/titer
fi
# an upgrade replaces the running binary without dropping connections (docs/ADMIN.md "Binary upgrade"); the new process takes over within
# 20 s (its MainPID), or refuses (it logs why and the old one goes on): the refusal is shown here, since the
# package manager would report the upgrade done while the binary before still runs
titer_upgrade() {
    old=$(systemctl show -p MainPID --value "$1" 2> /dev/null || echo 0)
    t0=$(date +%s)
    systemctl kill --kill-whom=main -s SIGUSR2 "$1" 2> /dev/null || return 0
    i=0
    while [ $i -lt 40 ]; do
        sleep 0.5
        now=$(systemctl show -p MainPID --value "$1" 2> /dev/null || echo 0)
        if [ -n "$now" ] && [ "$now" != 0 ] && [ "$now" != "$old" ]; then
            return 0
        fi
        if journalctl -q -u "$1" --since "@$t0" -o cat 2> /dev/null | grep -q 'upgrade: the new titer exited'; then
            break
        fi
        i=$((i + 1))
    done
    echo "titer: $1 still runs the binary before this upgrade (pid $old); the new one did not take over:" >&2
    # the new process ends before journald ties it to the unit: its messages are read by its pid, which the old one logs
    up=$(journalctl -q -u "$1" --since "@$t0" -o cat 2> /dev/null | grep 'upgrade: ' |
        awk '/upgrade: starting/ { b = "" } { b = b $0 "\n" } END { printf "%s", b }' || true)
    child=$(echo "$up" | sed -n 's/.*upgrade: starting .* (pid \([0-9]*\)).*/\1/p' | tail -n 1)
    { [ -z "$child" ] || journalctl -q "_PID=$child" --since "@$t0" -o cat 2> /dev/null | tail -n 6; echo "$up"; } |
        sed 's/^/  /' >&2 || true
    echo "titer: once the cause is fixed (titer -t as titer's user names it), systemctl restart $1 starts the new binary" >&2
}
# the unit files a running unit was started from against those installed now: its ExecStartPost= leaves a hash of
# them with the invocation in /run/titer-unit; the binary upgrade keeps the sandbox, capabilities and limits of the
# start (systemd applies them only at a start), so a unit started from other files, or without that record (started
# by a version before it), is restarted instead (docs/ADMIN.md "Binary upgrade")
titer_unit_changed() {
    f=$(systemctl show -p FragmentPath -p DropInPaths --value "$1" 2> /dev/null) || return 0
    [ "$(cat "/run/titer-unit/$1" 2> /dev/null)" != "$(systemctl show -p InvocationID --value "$1") $(cat $f | sha256sum)" ]
}
# the unit's configuration checked by the installed binary as the unit's user (its ExecStart= with -t, the
# configuration file a drop-in names included): status 1 and the refusal in out when it is refused; 0 when it is
# taken or cannot be checked (no ExecStart= or User= known, no runuser). The command line is split by set, not by a
# parameter expansion with a percent sign: the RPM's copy of this text goes through rpm's macro expansion, which halves a doubled one
titer_check() {
    out=
    cmd=$(systemctl show -p ExecStart --value "$1" 2> /dev/null | sed -n 's/.*argv\[\]=\([^;]*\) ;.*/\1/p' | head -n 1)
    user=$(systemctl show -p User --value "$1" 2> /dev/null)
    [ -n "$cmd" ] && [ -n "$user" ] && command -v runuser > /dev/null 2>&1 || return 0
    set -- $cmd
    bin=$1
    shift
    out=$(runuser -u "$user" -- "$bin" -t "$@" 2>&1)
}
# the restart in place of the binary upgrade, after the new binary has checked the unit's configuration as the unit's
# user (titer_check): a configuration the new version refuses keeps the running titer (status 1: the binary upgrade
# is tried, which refuses it alike and prints why)
titer_restart() {
    if ! titer_check "$1"; then
        echo "titer: $1 was started from other unit files (or before their record), but the new binary refuses its configuration:" >&2
        echo "$out" | tail -n 6 | sed 's/^/  /' >&2
        echo "titer: once the cause is fixed, systemctl restart $1 starts the new binary with the unit's sandbox" >&2
        return 1
    fi
    echo "titer: $1 was started from other unit files (or before their record): restarted, systemd applies a unit's sandbox only at a start"
    systemctl try-restart "$1" 2> /dev/null ||
        echo "titer: systemctl try-restart $1 failed (journalctl -u $1 names why)" >&2
    return 0
}
# the firewall of the new version (titer system apply, made by the new binary): the handover keeps the table inet
# titer the version before loaded, so a unit whose firewall is loaded gets a reload (ExecReload= applies it as root:
# the table is replaced in one nft transaction, without a gap)
titer_reapply() {
    %{_sbindir}/titer system status 2> /dev/null | grep -q 'nftables table inet titer ' || return 0
    systemctl reload "$1" 2> /dev/null ||
        echo "titer: systemctl reload $1 failed; the firewall of this version is loaded at its next reload or start" >&2
}
# the unit that takes the system changes back (titer-system.service, titer-system@NAME.service for titer@NAME.service),
# new with the forward guard fix: a unit that runs since an earlier version gets it started now, or its next stop
# would leave the table inet titer loaded
titer_companion() {
    systemctl start "titer-system${1#titer}" 2> /dev/null ||
        echo "titer: systemctl start titer-system${1#titer} failed; the next stop of $1 may leave its firewall loaded" >&2
}
# a running unit: its companion, then the restart (other unit files) or the binary upgrade and the new firewall
titer_update() {
    titer_companion "$1"
    if titer_unit_changed "$1" && titer_restart "$1"; then
        return 0
    fi
    titer_upgrade "$1"
    titer_reapply "$1"
}
# the unit files of this version loaded (systemd's own reload comes at the end of the transaction): the
# comparison reads their paths
if [ $1 -ge 1 ] && [ -d /run/systemd/system ]; then
    systemctl daemon-reload 2> /dev/null || :
fi
if [ $1 -ge 1 ] && systemctl is-active -q titer.service 2> /dev/null; then
    titer_update titer.service
fi
# and every running instance of titer@.service
if [ $1 -ge 1 ]; then
    for u in $(systemctl list-units --state=active --plain --no-legend 'titer@*.service' 2> /dev/null | cut -d' ' -f1); do
        titer_update "$u"
    done
fi

%pre -n titer-monitoring
%if (0%{?fedora} && 0%{?fedora} < 42) || (0%{?rhel} && 0%{?rhel} < 10)
%sysusers_create_compat packaging/monitoring/package/titer-monitoring.sysusers
%endif
exit 0

# neither enabled nor started by the installation (Fedora's presets disable them): titer-monitoring enable
%post -n titer-monitoring
%systemd_post titer-monitoring.target titer-prometheus.service titer-grafana.service

%preun -n titer-monitoring
# the removal: the login prometheus that titer-monitoring enable added leaves titer's admin_users (only that one)
if [ $1 -eq 0 ]; then
    %{_sbindir}/titer-monitoring remove-login || :
fi
%systemd_preun titer-monitoring.target titer-prometheus.service titer-grafana.service

# an upgrade restarts the services that run, with the new files (try-restart: stopped ones stay stopped)
%postun -n titer-monitoring
%systemd_postun_with_restart titer-prometheus.service titer-grafana.service

%files -n titer-monitoring
%license LICENSE
%{_sbindir}/titer-monitoring
%{_mandir}/man8/titer-monitoring.8*
%{_unitdir}/titer-monitoring.target
%{_unitdir}/titer-prometheus.service
%{_unitdir}/titer-grafana.service
%{_sysusersdir}/titer-monitoring.conf
%{_datadir}/titer-monitoring
%dir %{_sysconfdir}/titer-monitoring
%config(noreplace) %{_sysconfdir}/titer-monitoring/titer-monitoring.conf
%config(noreplace) %{_sysconfdir}/titer-monitoring/prometheus.yml
%config(noreplace) %{_sysconfdir}/titer-monitoring/alerts.yml
%config(noreplace) %{_sysconfdir}/titer-monitoring/grafana.ini
%dir %{_sysconfdir}/titer-monitoring/grafana
%dir %{_sysconfdir}/titer-monitoring/grafana/provisioning
%dir %{_sysconfdir}/titer-monitoring/grafana/provisioning/datasources
%dir %{_sysconfdir}/titer-monitoring/grafana/provisioning/dashboards
# empty: Grafana reads alert rules, plugins and notifiers from them (none provisioned)
%dir %{_sysconfdir}/titer-monitoring/grafana/provisioning/alerting
%dir %{_sysconfdir}/titer-monitoring/grafana/provisioning/plugins
%dir %{_sysconfdir}/titer-monitoring/grafana/provisioning/notifiers
%config(noreplace) %{_sysconfdir}/titer-monitoring/grafana/provisioning/datasources/prometheus.yml
%config(noreplace) %{_sysconfdir}/titer-monitoring/grafana/provisioning/dashboards/titer.yml
# created by the units as well (StateDirectory=)
%dir %{_sharedstatedir}/titer-monitoring

%files
%license LICENSE THIRD-PARTY-NOTICES
%doc %{_docdir}/titer
%{_sbindir}/titer
%{_sbindir}/titerctl
%{_mandir}/man5/titer.conf.5*
%{_mandir}/man8/titer.8*
%{_mandir}/man8/titerctl.8*
%{_unitdir}/titer.service
%{_unitdir}/titer@.service
%{_unitdir}/titer-system.service
%{_unitdir}/titer-system@.service
%{_unitdir}/titer.socket
%{_sysusersdir}/titer.conf
%dir %{_sysconfdir}/titer
%config(noreplace) %{_sysconfdir}/titer/titer.conf
%config(noreplace) %{_sysconfdir}/titer/rules.conf
# the example configurations (none of them active), configuration files as well: an upgrade keeps their changes
%dir %{_sysconfdir}/titer/examples
%config(noreplace) %{_sysconfdir}/titer/examples/*
%config(noreplace) %{_sysconfdir}/logrotate.d/titer
# created by titer.service as well (StateDirectory=, LogsDirectory=)
%dir %attr(0750,titer,titer) %{_sharedstatedir}/titer
%dir %attr(0750,titer,titer) %{_localstatedir}/log/titer

%changelog
* Sat Jan 02 2027 Arthur Tumanyan <arthurtumanyan@gmail.com> - 1.1.2-1
- Security fixes: TCP urgent data in the relay, a second ClientHello over TCP, client Initials that quic listeners left unread.
- Fixes: name lookups through systemd 262 under seccomp, binary upgrades within seconds under systemd, memory after a reload of lists.

* Fri Dec 25 2026 Arthur Tumanyan <arthurtumanyan@gmail.com> - 1.1.1-1
- Fixes of the tests and documentation examples of 1.1.0 for other build systems; titer itself is unchanged.

* Fri Dec 25 2026 Arthur Tumanyan <arthurtumanyan@gmail.com> - 1.1.0-1
- OpenBSD and FreeBSD ports, fail-closed firewall start, low-port cleanup on upgrade and the changes
  listed in CHANGELOG.md under 1.1.0.

* Tue Dec 01 2026 Arthur Tumanyan <arthurtumanyan@gmail.com> - 1.0.0-3
- Documentation example with systemd-analyze skipped where systemd-analyze cannot run in the build root.

* Tue Dec 01 2026 Arthur Tumanyan <arthurtumanyan@gmail.com> - 1.0.0-2
- Test of the open-file limit with a dns listener independent of the build system's resolver.

* Tue Nov 17 2026 Arthur Tumanyan <arthurtumanyan@gmail.com> - 1.0.0-1
- First release of titer.
