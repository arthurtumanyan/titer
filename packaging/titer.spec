# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
# Fedora / RHEL / CentOS Stream package (docs/INSTALL.md). The build follows the distribution's defaults: the flags
# of %%{optflags} and %%{build_ldflags} (debug information, hardening, build ID), nothing stripped by the spec or by
# make install; rpm's own post-install step moves the debug information into titer-debuginfo and the sources it
# names into titer-debugsource, and leaves the installed binary without it.
Name:           titer
Version:        1.0.0
Release:        3%{?dist}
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
Requires:       titer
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
    rm -f %{_sharedstatedir}/titer/changes.json %{_sharedstatedir}/titer/changes.json.lock %{_sharedstatedir}/titer/changes.json.new
fi
# an upgrade replaces the running binary without dropping connections (docs/ADMIN.md "Binary upgrade")
if [ $1 -ge 1 ] && systemctl is-active -q titer.service 2> /dev/null; then
    systemctl kill --kill-whom=main -s SIGUSR2 titer.service || :
fi
# and every running instance of titer@.service
if [ $1 -ge 1 ]; then
    for u in $(systemctl list-units --state=active --plain --no-legend 'titer@*.service' 2> /dev/null | cut -d' ' -f1); do
        systemctl kill --kill-whom=main -s SIGUSR2 "$u" || :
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
* Tue Dec 01 2026 Arthur Tumanyan <arthurtumanyan@gmail.com> - 1.0.0-3
- Documentation example with systemd-analyze skipped where systemd-analyze cannot run in the build root.

* Tue Dec 01 2026 Arthur Tumanyan <arthurtumanyan@gmail.com> - 1.0.0-2
- Test of the open-file limit with a dns listener independent of the build system's resolver.

* Tue Nov 17 2026 Arthur Tumanyan <arthurtumanyan@gmail.com> - 1.0.0-1
- First release of titer.
