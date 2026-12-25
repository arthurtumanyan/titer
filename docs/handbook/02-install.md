# 2. Installation

<!-- handbook: part I, kind task -->

This chapter covers the packages, the static binaries, the container image, a build from the source tree, the build features and the licence.

## What it does and when to use it

titer is one program, `titer`, with `titerctl` as a second name of the same file. Every way of installing it gives the same binary of one feature set, a configuration that serves the machine itself and refuses nothing, and a service under the system's init:

| Way | For | What it carries |
|---|---|---|
| a package: rpm (Fedora, RHEL, CentOS Stream), deb (Debian, Ubuntu; amd64, arm64), apk (Alpine, with OpenRC) | servers and desktops | the `full` features, the service, the user `titer`, man pages, log rotation |
| the container image | Docker, Kubernetes | `full`, static, about 1 MB, uid 65532 |
| an OpenWrt package (ipk for 24.10, apk for 25.12) | routers | `full`, or the smaller `titer-forward` and `titer-mini` |
| a static binary (x86_64, aarch64, armv7, mipsel, mips) | any Linux | `full` |
| a build from the source tree | other systems, a smaller binary | the feature set chosen |

**Licence.** titer is free software under the GNU Affero General Public License, version 3 (AGPL-3.0-only); the terms are in LICENSE, and THIRD-PARTY-NOTICES lists the third-party components with their licence texts. Every package, the image and the static release carry both files (docs/INSTALL.md "Licence" names the paths), and `titer --licences` prints them.

## Diagram

![From one source tree: make builds a binary of a feature set (minimal, forward, full); the packages for Fedora, Debian and Ubuntu, Alpine and OpenWrt, the container image and the static binaries carry the full set; all of them install titer, titerctl, the man pages and a service under systemd, OpenRC or procd](../img/install-paths.svg)

## What is needed

- Linux on x86_64, aarch64, armv7, mips or mipsel, with glibc or musl; titer uses seccomp, and Landlock where the kernel has it.
- Root for the installation: a root shell (`sudo -i`) or each command behind `sudo`; apt, dnf and apk run as another user refuse to change the system.
- For a development build from the source tree: gcc or clang, make; nothing else (titer uses only the C library). For the packages: the distribution's package tools (docs/INSTALL.md "Building the packages").

## Files

**From the repositories.** On Fedora and on EL 9 and 10 the COPR project `atumanyan/titer`, for x86-64 and arm64, carries `titer`, `titer-monitoring` and the debug packages; an upgrade comes with the system's other updates. The Launchpad PPA `ppa:tumanyan/titer` for Ubuntu awaits its first build (docs/INSTALL.md "From the PPA"). As root (docs/INSTALL.md "From COPR" has the debug packages and the removal):

```sh
# Fedora, RHEL, CentOS Stream, AlmaLinux, Rocky Linux
dnf -y install dnf-plugins-core
dnf -y copr enable atumanyan/titer
dnf -y install titer
systemctl enable --now titer
```

The files of a release (docs/INSTALL.md "Getting the packages") or a build from the source tree (`make rpm`, `make deb`, `make apk`, `make openwrt`, `make container`, `make cross`; docs/INSTALL.md "Building the packages") are installed, as root:

```sh
# Debian, Ubuntu: enabled and started at once, as Debian packages do; titer-doc (optional) holds the guides
apt install ./titer_1.0.0_amd64.deb ./titer-doc_1.0.0_all.deb
# Fedora, RHEL, CentOS Stream: as Fedora's presets require, not started by the package
dnf install ./titer-1.0.0-1.fc45.x86_64.rpm
systemctl enable --now titer
# Alpine (OpenRC)
apk add --allow-untrusted ./titer-1.0.0-r0.apk ./titer-openrc-1.0.0-r0.apk ./titer-doc-1.0.0-r0.apk
rc-update add titer default
rc-service titer start
# OpenWrt 24.10, 25.12
opkg install ./titer_1.0.0-r1_mipsel_24kc.ipk
apk add --allow-untrusted ./titer-1.0.0-r1.apk
```
An OpenWrt router can take the packages from the feed of the releases instead, after the feed's key is installed (docs/INSTALL.md "OpenWrt", "The package feed": the key's fingerprint `a4124b01132a836d`):

```sh
# OpenWrt 24.10: the key, the feed line, then opkg
wget -O /tmp/titer-feed.pub https://github.com/arthurtumanyan/titer/releases/latest/download/titer-feed.pub
opkg-key add /tmp/titer-feed.pub
echo 'src/gz titer https://github.com/arthurtumanyan/titer/releases/latest/download' >> /etc/opkg/customfeeds.conf
opkg update && opkg install titer
```

A Raspberry Pi or another ARM board with a 64-bit Debian 13 or Ubuntu 24.04 system takes `titer_1.0.0_arm64.deb` (docs/INSTALL.md "Raspberry Pi and other ARM boards").

(`--allow-untrusted` because a locally built package is signed with a key of the build, not of the distribution.) Prometheus and Grafana for the installed titer come as the package `titer-monitoring`, which starts nothing until `titer-monitoring enable`; on Debian and Ubuntu `titer-monitoring setup-repo` adds Grafana's APT repository and installs Prometheus and Grafana (chapter 17, "Files"; docs/INSTALL.md "titer-monitoring"). Each package and its service are tested in a clean container of its distribution, and the OpenWrt packages in OpenWrt booted in qemu (`make docker-test`, `make openwrt-test`; docs/INSTALL.md "Package tests").

The container image, with a logins file (a proxy on all addresses without logins would be open to everyone):

```sh
docker run -d --name titer --cap-drop ALL --security-opt no-new-privileges --read-only \
    --tmpfs /run/titer:uid=65532,gid=65532,mode=0750 \
    -v ./proxy_users:/etc/titer/proxy_users:ro \
    -p 3910:3910 -p 1080:1080 titer:1.0.0
```

A static binary, checked against the release's checksums (LICENSE and THIRD-PARTY-NOTICES come beside the binaries, in SHA256SUMS too):

```sh
sha256sum -c --ignore-missing SHA256SUMS
install -m 755 titer-1.0.0-linux-aarch64 /usr/local/sbin/titer
ln -s titer /usr/local/sbin/titerctl
```

A development build in the source tree, on Debian or Ubuntu (Fedora: `dnf install gcc make nftables curl bind-utils`):

```sh
sudo apt install build-essential nftables curl dnsutils
cd titer
make
sudo make install install-systemd install-config PREFIX=/usr
sudo systemd-sysusers
titer -V
```

**The configuration directory.** Every package installs `/etc/titer/titer.conf`, the default configuration the service runs (its first lines say so), `rules.conf`, and `/etc/titer/examples`: the example configurations of examples/ whose features the package has, with their rules, lists, pages and logins, none of them active (`titer` and the image: ten examples; OpenWrt `titer-forward` one, `titer-mini` none; the static binaries come with the same set as `titer-1.0.0-etc.tar.gz`). Each file there is a configuration file of the package, so a changed one stays on an upgrade. An example is checked where it lies, its relative paths being relative to its file (docs/INSTALL.md "The example configurations"):

```sh
titer -t -c /etc/titer/examples/gateway.conf
```

This installs `/usr/sbin/titer`, the `titerctl` link, the man pages (`man titer`, `man titer.conf`, `man titerctl`), the unit `titer.service` (which runs titer as the user `titer` with `/etc/titer/titer.conf`, checked with `titer -t` before each start) and the configuration of the packages. Every file a package installs is listed in docs/INSTALL.md "What the package installs".

**Build features.** Every feature beyond the core can be left out, which matters on small routers:

```sh
make FEATURES=minimal SMALL=1          # transparent/TPROXY/reverse proxy, rules, limits, reloads (no binary upgrade)
make FEATURES=forward SMALL=1          # minimal + explicit HTTP proxy, header privacy, lists, via
make FEATURES="lists ratelimit" SMALL=1
make                                   # the default feature set (FEATURES=full)
```

| Value | Meaning |
|---|---|
| `FEATURES=minimal`, `forward` | the presets for routers; `minimal` has no binary upgrade (a restart replaces titer) |
| `SMALL=1` | the smallest binary (`-Os`, link-time optimization, no unwind tables); the hardening flags stay |
| `FEATURES=full` (the default) | the default feature set: `ja4 lists netsrc classifier balance via ratelimit proxyproto account admin events httpproxy socks headers upgrade dns quic firewall pages` |

Measured with gcc 13.3.0 on x86_64, stripped, `SMALL=1`: minimal 313,672 bytes, forward 354,632 bytes, full 596,552 bytes (`make sizes` measures them again). The features and what each adds are listed in docs/DEVELOPER.md.

## Client side

Nothing on the clients yet: the packaged configuration serves the machine itself (an HTTP proxy on `127.0.0.1:3910`, a SOCKS proxy (SOCKS5, SOCKS 4 and 4a; chapter 5) on `127.0.0.1:1080`, the control socket `/run/titer/titer.sock`, the access log in the journal, no metrics endpoint). Chapters 3 to 10 put titer where the clients are.

## Checks

The features of the installed binary (`titer -V` names them; the chapters of Part II need these four):

```sh lab router
titer -V | tr ' ' '\n' | grep -x -E 'httpproxy|socks|dns|quic'
```
```
httpproxy
socks
dns
quic
```

A configuration line that needs a feature the binary does not have is refused when titer starts or is checked, with its name:

```
titer: /etc/titer/titer.conf:7: 'admin': this titer was built without admin (make FEATURES=...)
```

After the installation of a package, as root (the commands of the package tests):

```sh
systemctl status titer
titerctl stats
curl -x http://127.0.0.1:3910 https://example.com/ -o /dev/null -w '%{http_code}\n'
journalctl -t titer -n 5
```

`titerctl stats` prints the counters of the running titer; the request through the proxy answers `200`; the journal shows titer's start (`started N worker(s), 2 listener(s)`) and the request's access-log line.

## Logs and Grafana

titer's own messages go to its standard error, which systemd keeps in the journal (`journalctl -u titer`), OpenRC and OpenWrt in syslog (`logread -e titer` on OpenWrt), the container in `docker logs`. With a metrics endpoint (`admin`, chapter 17), the version of the running binary:

| Metric | Shows |
|---|---|
| `titer_build_info{version,commit,package,revision}` | always 1; the version, the commit of the build, the version of its package and its release revision as labels (several values: a fleet in the middle of an upgrade) |
| `titer_uptime_seconds` | seconds since the process started |

## Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| Alpine: a titer started by hand still runs after `apk del titer` | it ends once apk has finished (SIGTERM, up to 60 s for its connections) | nothing; `kill $(cat /run/titer/titer.pid)` ends it at once |
| `systemctl start titer` fails right after the installation | an error in a changed titer.conf, or port 3910/1080 in use | `journalctl -u titer -n 20`; `titer -t -c /etc/titer/titer.conf` |
| the user `titer` is missing after `make install` | `systemd-sysusers` was not run | `systemd-sysusers` (the packages do it) |
| a static binary does not start on a router | the wrong architecture (mipsel and mips differ in byte order) | `uname -m`; the matching binary |
| OpenWrt: a directive is refused after a switch of the variant | `titer-forward` and `titer-mini` lack features | `titer -t` names it; the `titer` package |
| `dnf install` or `apt install` refused: `requires superuser privileges`, `has to be run with superuser privileges`, `Could not open lock file`; `apk add`: `Unable to open log: Permission denied` | the command ran as a user other than root | the same command behind `sudo`, or in `sudo -i` |
| `landlock: this kernel has no Landlock` | an older kernel or OpenWrt | nothing: titer runs without file system rules; seccomp stays |
| `landlock: a system call filter refuses Landlock's calls` | a service unit whose `SystemCallFilter=` lacks Landlock's calls (the units of revision 6 and earlier), or names them only as the group `@sandbox` (the earlier units of revision 7 and later) under systemd before 254 (Debian 12, EL9) | the package's unit, `systemctl daemon-reload`, a restart ([chapter 15](15-service.md)) |

## Undo

| | Command | What stays |
|---|---|---|
| a development build | no `make uninstall`: `systemctl disable --now titer`, then `rm /usr/sbin/titer /usr/sbin/titerctl /usr/lib/systemd/system/titer.service /usr/lib/systemd/system/titer@.service /usr/lib/systemd/system/titer.socket /usr/lib/sysusers.d/titer.conf` and the man pages | `/etc/titer` |
| Debian, Ubuntu | `apt remove titer titer-doc`; `apt purge titer` also removes the package's files in `/etc/titer`, `/var/lib/titer`, `/var/log/titer` | files made in `/etc/titer` by hand |
| Fedora | `dnf remove titer`; also removes `/var/lib/titer`, `/var/log/titer` | changed configuration files as `.rpmsave` |
| Alpine | `apk del titer titer-openrc titer-doc`; also removes `/var/lib/titer`, `/var/log/titer` | changed configuration files |
| OpenWrt | `opkg remove titer` (24.10), `apk del titer` (25.12); also removes `/var/lib/titer`, `/var/log/titer` | changed configuration files |

The system user `titer` stays after removal, so that files it owned are never given to a later user with the same uid.

