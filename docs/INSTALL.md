# Installing titer

titer is packaged for Fedora, RHEL and CentOS Stream (RPM), for Debian and Ubuntu (deb), for Alpine (apk, with an OpenRC script) and for OpenWrt (ipk or apk, with a procd script), and comes as a container image and as static binaries. All of them contain the same build: every feature of the `full` set (`titer -V` lists them), linked only against the C library (glibc, musl on Alpine and OpenWrt; static in the image). OpenWrt also has two smaller variants. On OpenBSD titer is built from the source tree (section "OpenBSD"). titer is free software (GNU Affero General Public License, version 3 only); a build from the source tree (`make && make install`, docs/DEVELOPER.md) makes the same program.

| Package | Features (`titer -V`) | Systems |
|---|---|---|
| `titer` | full: `ja4 lists netsrc classifier balance via ratelimit proxyproto account admin events httpproxy socks headers upgrade dns quic firewall pages` | published (section "Getting the packages"): deb (Debian 13, Ubuntu 24.04 and later), RPM (Fedora), apk (Alpine), each for x86-64 and arm64; built from the tree (section "Building the packages"): deb (Debian 12, 13, Ubuntu 24.04, 26.04), RPM (Fedora, EL 9, EL 10), apk (Alpine 3.24), OpenWrt (also the smaller `titer-forward`, `titer-mini`), the container image, the static binaries |
| `titer-monitoring` | none (Prometheus and Grafana for the local titer, section "titer-monitoring") | deb (Architecture all), RPM (noarch), apk (noarch) |
| `titer-doc` | none (the guides; on Alpine also the manual pages) | deb (Architecture all), apk (with `titer`) |

The table and the paragraphs below are about the Linux distributions; OpenWrt installs fewer files (section "OpenWrt").

## Getting the packages

The packages of a release are files of its page under the releases of the project's repository, https://github.com/arthurtumanyan/titer/releases (the release of the tag `vVERSION`; `gh release download vVERSION --repo arthurtumanyan/titer` fetches every file of it, `--pattern` some). The workflows of the repository build them from the tagged commit, each in a clean container of the distribution on a machine of the architecture, where the package's tests run (docs/DEVELOPER.md "Continuous integration and releases"):

| Kind | Built on | Architectures | Files |
|---|---|---|---|
| deb | Debian 13 (`debian:13`) | amd64, arm64 | `titer_VERSION_ARCH.deb`, `titer-dbgsym_VERSION_ARCH.deb`, `titer-doc_VERSION_all.deb`, `titer-monitoring_VERSION_all.deb` |
| rpm | Fedora (`fedora:latest`) | x86_64, aarch64 | `titer-VERSION-1.fcN.ARCH.rpm`, `titer-debuginfo-VERSION-1.fcN.ARCH.rpm`, `titer-debugsource-VERSION-1.fcN.ARCH.rpm`, `titer-monitoring-VERSION-1.fcN.noarch.rpm` |
| apk | Alpine (`alpine:latest`) | x86_64, aarch64 | `titer-VERSION-r0.ARCH.apk`, `titer-doc-VERSION-r0.ARCH.apk`, `titer-openrc-VERSION-r0.ARCH.apk`, `titer-monitoring-VERSION-r0.noarch.apk` |
| source | | | `titer-VERSION.tar.gz`, `titer-VERSION-1.fcN.src.rpm` |

The deb needs libc6 2.38 or later: it installs on Debian 13 and on Ubuntu 24.04 and later, not on Debian 12. The RPM is that of the Fedora release current at the build (`fcN`). The apk files carry the architecture in their names (an apk file has none) and are signed with a key that exists for one build only, so they are installed with `apk add --allow-untrusted`. The OpenWrt packages are files of the release as well, with the signed index that makes the release a package feed (section "OpenWrt", "The package feed"). The other systems of the table above, the container image and the static binaries are built from the tree (section "Building the packages"). The dnf repository (the Fedora COPR project, Fedora and EPEL) is in the section "From COPR"; the apt repository (a Launchpad PPA) awaits its first build (section "From the PPA").

Each release also holds `SHA256SUMS` (the SHA-256 of every other file), `SHA256SUMS.asc` (its detached OpenPGP signature, made with the signing subkey of the release key `162CB4139CC7C77F0130CA89A29435275BEECF2B`) and `titer-VERSION.spdx.json` (the SPDX document of the release). The downloaded files are checked in the directory that holds them:

1. `gpg --keyserver keyserver.ubuntu.com --recv-keys 162CB4139CC7C77F0130CA89A29435275BEECF2B` imports the public release key (keys.openpgp.org holds it too).
2. `gpg --verify SHA256SUMS.asc SHA256SUMS` proves the list: "Good signature", with that fingerprint as the primary key's.
3. `sha256sum -c --ignore-missing SHA256SUMS` proves every downloaded file against the list.
4. `gh attestation verify FILE --repo arthurtumanyan/titer` proves that FILE was built by the workflow of the repository from the tagged commit.

The pre-release "latest build" (tag `latest`) holds the packages of the newest commit of the branch `main`, replaced by every push. Their version sorts below the release they precede, so that the release of that version replaces them as an upgrade: the deb `VERSION~gitDATE.SHA` (its file name has `-` in place of `~`), the RPM `VERSION-0.DATEgitSHA`, the apk `VERSION_preDATE`, with DATE the day of the commit and SHA its abbreviated id. They are not signed; `SHA256SUMS` lists their checksums.

## From the PPA

The Launchpad PPA `ppa:tumanyan/titer` (Ubuntu 24.04 and 26.04) awaits its first build at Launchpad; until it is published, the deb of the release page (section "Getting the packages") installs on these systems.

## From COPR

The Fedora COPR project `atumanyan/titer` holds `titer`, `titer-monitoring`, `titer-debuginfo` and `titer-debugsource` for the current Fedora releases (43, 44, 45 and rawhide) and for EPEL 9 and 10 (RHEL, CentOS Stream, AlmaLinux, Rocky Linux), for x86_64 and aarch64. COPR builds them from the source RPM of a release, with the package's tests, and signs them with the project's key, fingerprint `8D4BE92BB9FA56853038B208B1B0F3FCD4F7B6FA`, which dnf imports from https://download.copr.fedorainfracloud.org/results/atumanyan/titer/pubkey.gpg on the first installation and shows with that fingerprint. The commands run as root.

### Enabling the project

The same on Fedora and on EL 9 and EL 10; `dnf copr enable` picks the chroot of the system (`fedora-44-x86_64`, `epel-9-aarch64` ...).

```sh
dnf -y install dnf-plugins-core
dnf -y copr enable atumanyan/titer
```

### Installing from COPR

```sh
dnf -y install titer titer-monitoring
titer -V
titer -t -c /etc/titer/titer.conf
```

As Fedora's presets require, the package does not start the service; `systemctl enable --now titer` does (section "Fedora, RHEL, CentOS Stream").

### Debug packages from COPR

```sh
dnf -y debuginfo-install titer
```

installs `titer-debuginfo` and `titer-debugsource` of the installed build (section "Debug packages").

### Upgrades from COPR

`dnf upgrade` takes the next build of the project and hands the running service over to the new binary (section "Upgrades"). The release of the COPR build counts up from that of the release page (`1.0.0-3` after `1.0.0-1`), so `dnf upgrade` replaces an RPM of the release page installed before by the build of the project.

### Removal of the COPR packages

```sh
dnf -y remove titer-debugsource titer-debuginfo titer-monitoring titer
dnf -y copr remove atumanyan/titer
```

Section "Removal" says what stays.

## What the package installs

| Path | What |
|---|---|
| `/usr/sbin/titer`, `/usr/sbin/titerctl` | the program; `titerctl` is a link to it |
| `/etc/titer/titer.conf` | configuration: an HTTP proxy on `127.0.0.1:3910`, a SOCKS proxy (SOCKS5, SOCKS 4 and 4a) on `127.0.0.1:1080`, the control socket `/run/titer/titer.sock`, the access log in the journal; the metrics endpoint is off (below) |
| `/etc/titer/rules.conf` | rules: everything allowed |
| `/etc/logrotate.d/titer` | rotation of `/var/log/titer/*.log` and the instances' `/var/log/titer/*/*.log` (daily, 14 kept, compressed; as user `titer`, then titer and its running instances are reloaded), used when `access_log` names a file there |
| `/usr/lib/systemd/system/titer.service` | the service (docs/ADMIN.md "Running under systemd"); not on Alpine |
| `/usr/lib/systemd/system/titer@.service` | further instances: `titer@NAME` runs `/etc/titer/NAME.conf` (docs/DEPLOYMENT.md "Several instances"); not on Alpine |
| `/usr/lib/systemd/system/titer.socket` | optional socket activation for the two listeners above, not enabled; not on Alpine |
| `/usr/lib/sysusers.d/titer.conf` | the system user and group `titer` the service runs as (Alpine: created by the package's pre-install script) |
| `/usr/share/man/man5/titer.conf.5`, `man8/titer.8`, `man8/titerctl.8` | manual pages |
| `/usr/share/doc/titer/copyright`, `THIRD-PARTY-NOTICES`; `/usr/share/licenses/titer/` | the licence and the third-party notices (section "Licence"; deb: `copyright` and `THIRD-PARTY-NOTICES` in `/usr/share/doc/titer`, RPM and apk: `LICENSE` and `THIRD-PARTY-NOTICES` in `/usr/share/licenses/PACKAGE`) |
| `/etc/titer/examples/` | the example configurations of examples/ (section "The example configurations"), none of them active: those whose features the package has |
| `/etc/init.d/titer`, `/etc/conf.d/titer` | Alpine only (package `titer-openrc`, with `titer`): the OpenRC script and its settings |
| `/usr/share/doc/titer/` | README, CHANGELOG, the guides (`docs/`) and the example configurations (`examples/`); Debian and Ubuntu: the guides in package `titer-doc`; Alpine: package `titer-doc`, with the man pages; the RPM ships all of it in `titer` |

The service creates `/run/titer` (pid file, control socket), `/var/lib/titer` (lists) and `/var/log/titer` (access log files) for the user `titer`, mode 0750 (the RPM owns the last two as well). The pid file `/run/titer/titer.pid` (`pid_file` in titer.conf) is what the OpenRC script follows; under systemd it is only informational. `/etc/titer` stays read-only for it. A change of `access_log` takes a restart (`systemctl restart titer`), not a reload.

The HTTP metrics endpoint (`/metrics`, `/stats`) is off in the shipped titer.conf: on loopback too every local user could read it, and with it the hosts the proxy's users visit and their addresses. `titerctl` uses the control socket (mode 0600) in its place. For a Prometheus scraper the two commented lines of titer.conf are turned on together, with a login file of `user:password` lines (mode 0600, owned by `titer`) whose user and password the scraper sends (docs/MONITORING.md "A production scrape configuration"):

```titer-conf-part
admin 127.0.0.1:9180
admin_users /etc/titer/admin.users
```

As installed, titer serves this machine only and refuses nothing. Listeners on other addresses, transparent and reverse proxying, lists and rules are added in `/etc/titer/titer.conf` and `/etc/titer/rules.conf` (titer.conf(5), the handbook docs/HANDBOOK.md, chapters 3 to 10). Every change is checked and applied with:

```
titer -t -c /etc/titer/titer.conf
systemctl reload titer            # OpenRC: rc-service titer reload
```

A proxy listener on a LAN address needs `proxy_users` (handbook chapter 4), otherwise anyone on that network may use it. Transparent, tproxy and `mark`/`dev` setups need capabilities that the unit does not grant by default; docs/ADMIN.md "Running under systemd" shows the drop-in.

## The example configurations

`/etc/titer/titer.conf` is the default configuration, the one the service runs; its first lines name it so and point to `/etc/titer/examples`. That directory holds the example configurations of the source tree's examples/ with their rules, host lists, pages and logins (examples/README.md describes each), as far as the build has the features each one needs; none of them is active. Every file of it is a configuration file of the package, like titer.conf and rules.conf: dpkg conffiles, `%config(noreplace)` in the RPM, the protected `/etc` of apk, the conffiles of the OpenWrt packages. A changed example therefore stays on an upgrade and a reinstallation, and on a removal where changed configuration files stay (apk, opkg; `.rpmsave` for the RPM; until `apt purge` on Debian).

| Package | `/etc/titer/examples` |
|---|---|
| `titer` (deb, RPM, apk), OpenWrt `titer`, the container image, the static binaries' `titer-VERSION-etc.tar.gz` | chain-edge, chain-hq, dns, elite, forward, gateway, quic, reverse, sources and titer (`.conf` with its rules file), `lists/`, `pages/`, `users.example`
| OpenWrt `titer-forward` | chain-hq (the one example without SOCKS, DNS or metrics) |
| OpenWrt `titer-mini` | none (every example needs a feature `minimal` lacks) |

Relative paths in an example are relative to its own file, so each one is checked where it lies:

```
titer -t -c /etc/titer/examples/forward.conf
```

An example becomes the configuration of a second service instance when it is copied to `/etc/titer/NAME.conf` together with the files it names (`titer@NAME`, docs/DEPLOYMENT.md "Several instances"), or the one of `titer.service` when it and its files replace titer.conf and rules.conf. `users.example` holds placeholder logins that every reader of the package knows: an example with `proxy_users users.example` gets a logins file of its own first. `make list-examples FEATURES=...` prints the set of a build, `make install-examples` installs it.

## Fedora, RHEL, CentOS Stream

```
dnf install ./titer-1.0.0-1.fc45.x86_64.rpm
systemctl enable --now titer
```

As Fedora's presets require, the package does not enable or start the service; the second command does. The package requires `logrotate` and `/usr/bin/kill` (util-linux, for `systemctl reload` where titer.conf has no `admin_socket`; otherwise the unit's reload runs `titerctl reload`, which waits for the result). On Fedora 42 and later rpm creates the user from the sysusers file; older releases create it in `%pre`.

## Debian, Ubuntu

```
apt install ./titer_1.0.0_amd64.deb ./titer-doc_1.0.0_all.deb
```

The packages are built for amd64 and arm64 (`titer_1.0.0_arm64.deb`, for a 64-bit ARM system); `titer-doc` is the same for both.

The service is enabled and started on installation, as Debian packages do, once the installed binary has taken its configuration (`titer -t` as the unit's user; a refused one leaves it stopped with the reason, section "Removal"). The package depends on `adduser` and `procps` (`/bin/kill`, for `systemctl reload` without `admin_socket`); `logrotate` and `titer-doc` are suggested. `titer` holds the manual pages, the README, the changelog and the example configurations; `titer-doc` (Architecture: all, optional) holds the guides and the handbook chapters (`/usr/share/doc/titer/docs/`). The documentation is compressed (`.gz`) as Debian does it. `titer-doc` depends on nothing, so it stays when `titer` is removed (`apt purge titer-doc` removes it). The same source builds and is tested on Debian 12 and 13 and Ubuntu 24.04 and 26.04 (section "Package tests"); on Debian 12, whose debhelper looks for units in `/lib/systemd/system` only, the units are installed there (the same directory on its merged `/usr`).

## Raspberry Pi and other ARM boards

A board with a 64-bit system takes the arm64 or aarch64 package of its distribution; the program and its files are those of the x86-64 package:

| System of the board | Package |
|---|---|
| Raspberry Pi OS (64-bit) of Debian 13 (trixie), Debian 13 arm64, Armbian of Debian 13 or Ubuntu 24.04 and later | `titer_VERSION_arm64.deb` of a release (section "Getting the packages"), installed as in "Debian, Ubuntu" |
| Ubuntu for Raspberry Pi (24.04 and later, arm64 or armhf) | the Launchpad PPA (section "From the PPA"), else the arm64 deb of a release |
| Fedora or EPEL 9 and 10 (aarch64) | the COPR project (section "From COPR"); on Fedora also `titer-VERSION-1.fcN.aarch64.rpm` of a release |
| Alpine (aarch64) | `titer-VERSION-r0.aarch64.apk` of a release |
| OpenWrt on an ARM router | the feed of a release (section "OpenWrt") for the aarch64 (mediatek-filogic) and armv7 (armsr-armv7) packages |

The deb needs libc6 2.38 or later, so Raspberry Pi OS of Debian 12 (bookworm) and 32-bit Raspberry Pi OS (armhf) have no published package: there titer is built from the source tree (`make && make install`, docs/DEVELOPER.md; a compiler (gcc or clang) and make are all it needs). A Raspberry Pi 3, 4, 5 or Zero 2 W runs a 64-bit system.

Tested on a board with an Allwinner H618 (aarch64, Linux 6.12 of Armbian) on 2026-12-01, in containers of `debian:13`: the arm64 deb of the release 1.0.0 installs, `titer -V` names the full feature set, `titer -t` accepts the shipped configuration, titer runs in the foreground with an HTTP proxy listener and passes a request with curl, and the package is purged; in a privileged container with a network namespace of its own on the board's kernel, `titer system apply` of a transparent configuration with `firewall yes` loads the table `inet titer`, and `titer system undo`, the package's removal and its purge leave `nft list ruleset`, the policy rules, the routes and the forwarding sysctls as they were. On that kernel titer 1.0.0 refused `forwarding yes` (`titer system apply: sysctl net.ipv6.conf.all.forwarding=1: No such file or directory`): the kernel took the number of `1\n` and left the newline, which 1.0.0 counted as a failed write. Later versions write the number alone and read the key back (CHANGELOG.md); with 1.0.0, `forwarding ipv4` avoids it where IPv6 is not routed.

## Alpine

```
apk add --allow-untrusted ./titer-1.0.0-r0.apk ./titer-openrc-1.0.0-r0.apk ./titer-doc-1.0.0-r0.apk
rc-update add titer default
rc-service titer start
```

(`--allow-untrusted` because a locally built package is signed with a key of the build, not of Alpine; with that key in `/etc/apk/keys` it is not needed.) As Alpine packages do, the package neither adds the service to a runlevel nor starts it. The pre-install script creates the system user and group `titer` (no home, shell `/sbin/nologin`).

The files of a release name the architecture (section "Getting the packages"): `apk add --allow-untrusted ./titer-1.0.0-r0.x86_64.apk ./titer-openrc-1.0.0-r0.x86_64.apk ./titer-doc-1.0.0-r0.x86_64.apk`.

The OpenRC script (`/etc/init.d/titer`) checks the configuration before every start and reload, as the user of `TITER_USER` whom titer runs as (so the files of that user that titer.conf names, such as a key, pass as they do for the service), creates the directories above, and starts titer with `start-stop-daemon` as the user `titer` with the ambient capability `cap_net_bind_service` only and no_new_privs; titer stays in the foreground and writes its own pid file, which a binary upgrade rewrites with the new process, so the script follows the upgrade. titer's own messages (stderr) go to syslog through `logger` (tag `titer`), the access log of the shipped configuration to syslog as well (`/var/log/messages` with busybox syslogd, which the script starts first when it is in a runlevel). Commands: The check runs through `titer system run-as` (titer(8)) with `env -i`: in a session of its own, without the terminal and the environment of the root shell that runs `rc-service`, its messages through a file of root's shown in printable ASCII; BusyBox's su(1), used before, kept both.

| Command | What |
|---|---|
| `rc-service titer start`, `stop`, `restart`, `status` | as for every OpenRC service; a stop sends SIGTERM (titer closes its listeners and connections and ends) and SIGKILL after 60 s; `titerctl drain` instead ends titer once its connections have finished |
| `rc-service titer reload` | `titer -t`, then `titerctl reload`: configuration and rules again, the process stays; it returns once titer has applied them and fails when titer refused them (SIGHUP, which does not wait, where titer.conf has no `admin_socket`) |
| `rc-service titer upgrade` | SIGUSR2: the new binary takes over the listening sockets, no connection is dropped; waits up to 30 s for the new process |
| `rc-service titer checkconfig` | `titer -t -c /etc/titer/titer.conf` as the user of `TITER_USER` |

`titer-openrc` needs `titer-bin`, which `titer` provides, so apk removes it (its pre-deinstall script stops the service) before the program: `apk del titer` removes `titer-openrc` and `titer-doc` with it where apk added them for `titer` (`openrc` and `docs` installed), and keeps both packages where `titer-openrc` was added by name (apk names the dependency then). A titer that the pid file `/run/titer/titer.pid` names and that OpenRC does not run (started by hand) ends once the apk transaction that removed the package is over (SIGTERM, up to 60 s for its connections).

`/etc/conf.d/titer` sets the configuration file, the user, the capabilities (tproxy listeners, `keep_client_ip` and `mark` rules also need `^cap_net_admin`, `dev` rules `^cap_net_raw`) and the stop timeout. The configuration has to keep `pid_file /run/titer/titer.pid`; the script refuses to start without it. OpenRC does not restart a titer that ends unexpectedly (the systemd unit does).

## OpenWrt

Three packages of the same source, built for size; one of them is installed at a time (they conflict):

| Package | Features | Size (ipk, mipsel / aarch64) | Installed (mipsel / aarch64) |
|---|---|---|---|
| `titer` | full (`titer -V`) | 193 KiB / 217 KiB | 450 KiB / 580 KiB |
| `titer-forward` | the HTTP proxy preset: `lists via httpproxy headers`; no SOCKS proxy, no metrics endpoint, no `titerctl` | 120 KiB / 135 KiB | 340 KiB / 340 KiB |
| `titer-mini` | `minimal`: transparent, tproxy, reverse and sni listeners and rules; no HTTP or SOCKS proxy, no metrics endpoint, no `titerctl` | 104 KiB / 118 KiB | 280 KiB / 340 KiB |

(The sizes are those of the 24.10 builds of `make openwrt`; "Installed" is the `Installed-Size` of the package, the licence and the third-party notices in /usr/share/doc/titer included.)

OpenWrt 24.10 installs `.ipk` files with opkg, 25.12 and later `.apk` files with apk:

```
opkg install ./titer_1.0.0-r1_mipsel_24kc.ipk                # OpenWrt 24.10
apk add --allow-untrusted ./titer-1.0.0-r1.apk               # OpenWrt 25.12
```

(`--allow-untrusted` because a locally built package is not signed with a key the router knows.) A variant is switched for another by removing the installed one first, in one command line (`opkg remove titer && opkg install ./titer-mini_1.0.0-r1_mipsel_24kc.ipk`, or with apk; the changed configuration files stay). `opkg install` or `apk add` of a variant beside another is refused: each variant names every other one in its conflicts, and opkg checks only those of the package it installs, a refusal that leaves nothing behind.

**The package feed.** A release holds the OpenWrt packages of the OpenWrt SDKs above (24.10: `titer_VERSION-r1_ARCH.ipk`, `titer-forward_...` and `titer-mini_...` for x86_64, mipsel_24kc, mips_24kc, aarch64_cortex-a53 and arm_cortex-a15_neon-vfpv4; 25.12: `titer-VERSION-r1.apk`, `titer-forward-VERSION-r1.apk` and `titer-mini-VERSION-r1.apk` for x86_64) and, beside them, the signed indexes that make the download address of the release a feed: `Packages`, `Packages.gz` and `Packages.sig` for opkg (one list of every architecture; opkg takes the entries of its own), `packages.adb` for apk, and the public keys `titer-feed.pub` (usign) and `titer-feed.pem` (apk), which are also packaging/openwrt/titer-feed.pub and titer-feed.pem of the source tree. `https://github.com/arthurtumanyan/titer/releases/latest/download` is the feed of the newest release, `https://github.com/arthurtumanyan/titer/releases/download/vVERSION` that of one version. The key is installed once, after its fingerprint (usign) or its SHA-256 (apk) is compared with the one printed here:

```
# OpenWrt 24.10 (opkg)
wget -O /tmp/titer-feed.pub https://github.com/arthurtumanyan/titer/releases/latest/download/titer-feed.pub
usign -F -p /tmp/titer-feed.pub          # a4124b01132a836d
opkg-key add /tmp/titer-feed.pub
echo 'src/gz titer https://github.com/arthurtumanyan/titer/releases/latest/download' >> /etc/opkg/customfeeds.conf
opkg update && opkg install titer

# OpenWrt 25.12 (apk)
wget -O /etc/apk/keys/titer-feed.pem https://github.com/arthurtumanyan/titer/releases/latest/download/titer-feed.pem
sha256sum /etc/apk/keys/titer-feed.pem   # 11e132ea657f826717c572969dcee020e371563951ecac3e4c6c48b5f2c5f29e
echo 'https://github.com/arthurtumanyan/titer/releases/latest/download/packages.adb' >> /etc/apk/repositories.d/customfeeds.list
apk update && apk add titer
```

opkg refuses an index whose `Packages.sig` the installed key does not verify, apk one that the key did not sign, and both then install nothing from the feed; `opkg upgrade titer` and `apk upgrade titer` take a newer release. `titer-forward` or `titer-mini` is installed the same way, by name. The feed signature is made by the release workflow (docs/DEVELOPER.md "Continuous integration and releases"); the release 1.0.0 was published before the feed and holds none. The packages of the rolling pre-release `latest build` carry the version `VERSION-r0`, below the release's `VERSION-r1`, and no index: they are installed by file, with `--allow-untrusted` on 25.12. Checked by `make openwrt-test` (step `feed`) in OpenWrt 24.10.8 and 25.12.6 with a feed made by packaging/openwrt-feed.sh and served over HTTP with a redirection, as the release's download address answers: without the key the index is refused, the key installed by the commands above, an index signed with another key and one changed after its signature refused, then titer installed from the feed and running.

**opkg's stuck state (24.10).** A package that opkg refuses later than its conflicts check, for a file an installed package owns, stays in `/usr/lib/opkg/status` as wanted but not installed (`Status: install ... not-installed`), and its conflicts count from then on: the packages of titer published before every variant named every other one (1.0.0-r1) get there when a variant whose conflicts do not name the installed one (`titer-mini` beside `titer`, for example) is installed beside it, and then every other variant, and `titer` itself, are refused for a conflict with a package that is not installed (`opkg remove` answers "No packages removed"). The entries of titer packages in that state are taken out of the status file (every installed package stays listed), after which the installation works:

```
awk 'BEGIN { RS = ""; ORS = "\n\n" } !(/^Package: titer/ && /(^|\n)Status: [^\n]* not-installed(\n|$)/)' /usr/lib/opkg/status > /tmp/opkg-status \
    && cat /tmp/opkg-status > /usr/lib/opkg/status
opkg install ./titer_1.0.0-r1_mipsel_24kc.ipk
```

(Checked on OpenWrt 24.10.8 in qemu by `make openwrt-test`, step `stuck`; apk on 25.12 keeps nothing of a refused installation.) The package depends on libc, libpthread and, on 32-bit targets, libatomic (used on mips only), all part of every OpenWrt image. It creates the user and group `titer` and enables and starts the service, as OpenWrt packages do.

| Path | What |
|---|---|
| `/etc/titer/rules.conf` | rules: everything allowed |
| `/etc/config/titer` | UCI settings of the service (below) |
| `/etc/init.d/titer` | the procd script |
| `/usr/sbin/titer`, `/usr/sbin/titerctl` | the program; `titerctl` (a link to it) only in `titer` |
| `/etc/titer/titer.conf` | configuration of the variant: `titer` has an HTTP proxy on `127.0.0.1:3910`, a SOCKS proxy (SOCKS5, SOCKS 4 and 4a) on `127.0.0.1:1080` and the control socket `/var/run/titer/titer.sock` (the metrics endpoint off, as above); `titer-forward` the HTTP proxy only; all three a transparent listener on port 299 (IPv4 and IPv6), `user titer` and the access log in the system log |

The procd script checks the configuration (`titer -t`) before every start and reload, creates `/var/run/titer` and `/var/log/titer` (mode 0750, user `titer`; on OpenWrt `/var` is in memory) and starts titer as root; titer opens its sockets and runs on as the user of the `user` line, with only the capabilities its listeners need (none for the shipped configuration; tproxy listeners and `keep_client_ip` keep `cap_net_admin`). titer's messages and the access log go to the system log (`logread -e titer`). procd restarts a titer that ends unexpectedly after 5 s, and gives up after 5 restarts of a titer that had run for less than an hour. On OpenWrt `/var` is `/tmp`, where every user may create names; the script makes each directory with `mkdir` (not `-p`) and refuses to start, with the reason in the system log, when a name on the way belongs to a user other than root, when the directory it is made in is writable by group or others, or when the directory itself is a link or belongs to another user: a link planted there is never followed or handed to `titer`.

| Command | What |
|---|---|
| `/etc/init.d/titer start`, `stop`, `restart`, `enable`, `disable` | as for every OpenWrt service; a start waits for titer at most `start_wait` seconds and fails, the changes of `titer system apply` taken back, when titer is not ready by then; a stop sends SIGTERM and SIGKILL after `term_timeout` seconds and takes those changes back, also of a titer that crashed, unless another titer of the same titer.conf runs (one started by hand) |
| `/etc/init.d/titer reload` | `titer -t`, the redirect set up again from `/etc/config/titer`, then `titerctl reload` (SIGHUP for the variants without titerctl and a configuration without `admin_socket`): configuration and rules again, the process stays; a configuration with errors is refused (logged) and the running titer is left as it is |
| `uci commit titer && reload_config` | the same reload after a change of `/etc/config/titer` |

`/etc/config/titer`:

| Option | Default | What |
|---|---|---|
| `enabled` | `1` | `0`: the script does not start titer (a reload stops it) |
| `conf` | `/etc/titer/titer.conf` | the configuration file |
| `redirect` | `0` | `1`: nftables (its own table `inet titer`, next to firewall4's) redirects TCP connections to ports 80 and 443 that arrive on `redirect_iface` to `redirect_port`; removed again on stop and with `0` on reload |
| `redirect_iface` | `br-lan` | the interface of the clients |
| `redirect_port` | `299` | the port of the transparent listener in titer.conf; a port below 1024, which no other local user may bind while titer is down (titer starts as root and switches to `user` after opening it) |
| `term_timeout` | `30` | seconds titer gets to end on stop |
| `start_wait` | `30` | seconds a start waits for titer to be ready (its `pid_file` names procd's instance; without `pid_file`, `titerctl status` reaches it at the `admin_socket`); titer not ready by then (a listener it cannot open, so that it ends at each respawn) is a failed start: the instance is deleted, the changes of `titer system apply` are taken back and the start fails. `0`, or a titer.conf with neither `pid_file` nor `admin_socket`: the start is not waited for |

With the redirect on, every LAN client's HTTP and HTTPS connection goes through titer's rules without settings on the clients (handbook chapter 6 shows the same with a plain nftables script):

```
uci set titer.main.redirect=1 && uci commit titer && /etc/init.d/titer reload
```

While titer is stopped by the script the redirect is gone and connections go directly; while it is being respawned they are refused. firewall4's default LAN zone accepts the connections to port 299; the WAN zone rejects them.

What OpenWrt does differently from the other packages:

- No binary upgrade without a gap: an upgrade of the package stops the old titer and starts the new one (procd supervises the process it started, so the SIGUSR2 hand-over of the other packages is not used); open connections are closed.
- OpenWrt's kernels have seccomp, which titer uses, but no Landlock; titer logs `landlock: this kernel has no Landlock` and runs without file system rules.
- Changed configuration files stay on an upgrade or a removal (opkg and apk conffiles); opkg puts the package's version beside a changed one as `NAME-opkg` (for example `/etc/titer/examples/elite.conf-opkg`). After a switch to another variant, `/etc/titer/titer.conf` has to fit the new one: `titer -t` names a directive of a missing feature.
- No man pages, logrotate file or documentation on the router; `/etc/titer/examples` holds the example configurations of the variant's features (section "The example configurations").

titer used about 1.5 MB of memory (resident) with the shipped configuration on an aarch64 board.

## OpenBSD

titer builds on OpenBSD from the source tree, with GNU make and the base compiler (clang); it links only libc there too. The free titer is a port, `packaging/openbsd/port` (`net/titer`): `make package` in a ports tree of the release makes its package, which installs titer, titerctl, titer-supervise, the manual pages, `/etc/rc.d/titer` and the samples of `/etc/titer` (owned by `_titer`, mode 640, user and group id 1001 until the ports team gives one; an `/etc/titer` that root made before the install and that its group and others cannot write stays root's, the samples copied into it by root with a message, and one of another owner gets nothing); it is not published as a package yet (packaging/openbsd/README.md says what the port still needs before an import). Every feature of the free titer is built on OpenBSD (`titer -V` lists them): the binary upgrade through titer-supervise, the firewall with the pf anchor `titer` (below), and the quic listener with pf `divert-to` and titer-opener (below). The port installs titer-opener and its rc.d script `titeropener` as well.

```sh
pkg_add gmake
gmake
gmake test                 # the unit tests and the feature test (bash: pkg_add bash); docs/openbsd/STATUS.md
doas gmake install-openbsd
```

`install-openbsd` installs titer, titerctl and titer-supervise in /usr/local/sbin, the manual pages in /usr/local/man, the rc.d(8) script `/etc/rc.d/titer`, and `/etc/titer/titer.conf` (the shipped configuration with its run directory in /var/run/titer, `user _titer` and `error_log syslog`) and `/etc/titer/rules.conf`, each only where it does not exist yet, and the newsyslog.conf(5) entry of a file access log in /usr/local/share/examples/titer/newsyslog.conf. The user and the service:

```sh
doas groupadd _titer
doas useradd -g _titer -d /var/empty -s /sbin/nologin -c titer _titer
doas chown _titer:_titer /etc/titer /etc/titer/titer.conf /etc/titer/rules.conf
doas rcctl enable titer
doas rcctl start titer
```

The script starts titer as `_titer` (the table below, `capabilities, user`); the `chown` lets titer write titer.conf, as on Linux. The daemon of the script is titer-supervise, which starts titer with the script's flags (`-c /etc/titer/titer.conf`; `rcctl set titer flags` changes them) and starts it again one second after an end that was not asked for, as `Restart=always` and `RestartSec=1s` of the systemd unit do: a crash, `kill -9`, the abort of a pledge(2) or unveil(2) violation, or an exit with an error status after the first three seconds. A clean exit (status 0: `titerctl drain`, a SIGTERM sent to titer itself) and `rcctl stop titer` end the service for good; a titer that exits with an error status within three seconds of its start (a titer.conf or a listener refused at a restart) is reported once in syslog (`titer-supervise: titer (pid N) exited with status S at its start; not started again`, after titer's own message) and not started again in a loop. The supervisor passes SIGTERM, SIGINT, SIGHUP, SIGUSR1 and SIGUSR2 to titer, logs each restart (`titer-supervise: titer (pid N) ended by signal 9; started again in 1 s`), reads no file, runs under pledge(2) `stdio proc exec recvfd` and unveil(2) of /usr/local/sbin/titer alone (unveil(2) resolves a symbolic link there once, at the supervisor's start: a new version is installed as the file itself, as pkg_add(1) does, and a link pointed at another file later is found only after `rcctl restart titer`), and leaves titer's own sandbox as it is; it also makes the binary upgrade, since titer under pledge(2) starts no program: `titerctl upgrade` (or SIGUSR2 to titer or the supervisor) has titer hand its listening sockets to titer-supervise, which starts the new /usr/local/sbin/titer as its own child; the new titer serves, the old one drains and exits after its last connection, and no connection is refused meanwhile (titer(8) SIGNALS; a titer started without titer-supervise refuses the upgrade with that reason); rc.subr(8) finds it by its command line and the script by its user as well (`rcctl check titer` reports the supervisor; a process of another user with the same command line is not taken for it by `rcctl check`, `start`, `stop` or `reload`). A titer that the package or `install-openbsd` replaces keeps running under the script it was started with: a titer started by the script of a version without the supervisor is stopped with `rcctl stop titer` before the update and started after it. The script creates /var/run/titer for `_titer` (it is emptied at boot; the control socket is bound there as `_titer` and the pid file is written there, so that the user removes both at the stop; `titerctl` without `-s` connects to `/var/run/titer/titer.sock` on OpenBSD) and checks the configuration (`titer -t`) before every start; `rcctl reload titer` sends SIGHUP (titer.conf and the rules read again; refused ones leave those in use), `rcctl stop titer` SIGTERM. titer stays in the foreground and rc.subr(8) puts it in the background. What titer writes to stderr, such as an error that stops it at the start, goes to syslog as `daemon.err` (rc.subr's `daemon_logger`; `rcctl set titer logger FACILITY.LEVEL` changes it). Its own messages (`error_log syslog`) and the access log (`access_log syslog`) go to syslogd through sendsyslog(2), which needs neither a socket nor a path; titer connects /dev/log once at the start and does not start without a running syslogd, as titer.conf(5) says, since the kernel drops the lines sent while no syslog daemon is registered. With `firewall yes` the script runs `titer system apply -c /etc/titer/titer.conf` as root after the configuration test of every start and before every reload, and `titer system undo --stop` after `rcctl stop titer` (not after the stop of `rcctl restart`, nor after a start that failed: the anchor stays and the LAN's connections are refused, never forwarded past titer); the forwarding stays until `titerctl undo` or the removal of the package (pkg_delete(1) runs `titer system undo`; an update does not). titer.conf is `_titer`'s, so root does not take its plan on trust: the first start applies nothing and writes the command that accepts the plan (`titer system apply --accept=SHA256 -c /etc/titer/titer.conf`) to syslog (`daemon.warning`, tag `titer`, /var/log/daemon); root runs it once, and again after each change of the plan (a reload applies a changed plan only once it is accepted). The steps the script runs as `_titer` (`titer -t` at a start and an upgrade, `titer system needs-root`, the read of titer's `pid_file` while an upgrade waits) run through `titer system run-as` with `env -i`: in a session of their own, without root's environment, their output through a file of root's shown in printable ASCII (su(1) kept root's session and most of its environment).

What a reload (SIGHUP, `titerctl reload`) cannot change on OpenBSD: listeners (`listen` changes are logged as kept until a restart or a binary upgrade), and the open-file limit, since pledge(2) leaves out `proc`, which setrlimit(2) needs (the start sets it). Under unveil a reopened access log (a rotation, a reload) is opened in its directory, which titer keeps open from the start (links judged as at the start); an access log in another directory is refused until a restart, and the file open until then stays in use.

What titer uses on OpenBSD in place of the Linux interfaces:

| Linux | OpenBSD |
|---|---|
| epoll, eventfd | kqueue(2), a pipe for each wake-up |
| `splice()` relay | `SO_SPLICE` (the kernel moves the data between the two sockets) |
| inotify (rule and list files) | kqueue `EVFILT_VNODE` on the directories and the files of a list |
| seccomp (`seccomp yes`, `log`) | pledge(2) with `stdio rpath wpath cpath inet dns unix` (`log`: with `error`, refused calls fail instead of ending titer) |
| Landlock (`landlock yes`) | unveil(2) of the same paths and permissions, with "w" on the unix sockets titer sends to (classifier and events `unix:` sinks: connect and sendto need it) and, for a titer that runs as root (keep_client_ip, or no user), only /etc/resolv.conf, hosts, services, protocols, localtime, pwd.db and group instead of all of /etc; paths that do not exist are left out, and the permissions of a directory named for several files (titer.conf, the access log, the pid file, the control socket) are joined into one call, since a second unveil of a path replaces the first |
| `SO_PEERCRED` (control socket) | `SO_PEERCRED` with OpenBSD's `struct sockpeercred`: the uid is checked, uid and pid are logged |
| capabilities, `user` | rc.d starts titer as `_titer` (the script's `daemon_user`, as `User=` of the unit) for ports from 1024 up; a titer.conf with a port below 1024 (DNS on 53, a `firewall yes` listener on 299) and `user _titer` has rc.d start titer as root (`titer system needs-root`, run as `_titer`, decides; TITER_SERVICE_USER=_titer is set): titer forks a helper of root's that binds those ports alone and switches to `_titer` for good before it reads anything (the helper ends once the listeners are open), so titer.conf stays `_titer`'s and the panel writes it; without `user` such a start is refused with the reason in syslog. No `keep_client_ip` as `_titer`; `rcctl set titer user root` has titer start as root, open its listeners and switch to `user` (titer.conf is then not written by titer) |
| nftables/iptables redirect, `SO_ORIGINAL_DST` | pf `divert-to`; the original destination is the local address of the accepted socket |
| TPROXY, `IP_TRANSPARENT` (`keep_client_ip`) | `SO_BINDANY`, which only root may set: titer refuses `keep_client_ip` together with `user` |
| `IP_PKTINFO` (dns listener on 0.0.0.0) | `IP_RECVDSTADDR` and `IP_SENDSRCADDR` |
| getrandom | arc4random_buf |
| `keepalive IDLE INTERVAL COUNT` (TCP_KEEPIDLE, TCP_KEEPINTVL, TCP_KEEPCNT) and the relay's check of a peer gone with data waiting (TCP_INFO) | `SO_KEEPALIVE` alone: the times are the system's (sysctl `net.inet.tcp.keepidle`, `net.inet.tcp.keepintvl`), and a peer gone with data waiting ends by the kernel's retransmission limit or `idle_timeout` |

Transparent mode on OpenBSD: titer.conf has a `transparent` listener, and pf.conf diverts the clients' connections to it; with `divert-to` the destination address stays as the client sent it, so titer connects there (pf.conf(5); `$lan` is the clients' interface):

```titer-conf-part
listen 127.0.0.1:299 transparent name=lan
```

```
pass in on $lan inet proto tcp to port { 80 443 } divert-to 127.0.0.1 port 299
```

The port is below 1024, so that no other local user can bind it and receive the diverted connections while titer is down; rc.d then starts titer as root by itself (with `user _titer` in titer.conf; `titer system needs-root` decides), titer opens its listeners and switches to `_titer`. A port of 1024 or above is named in a warning by `titer -t` under `firewall yes`, and refused from the next release.

`pfctl -f /etc/pf.conf` loads it. With `firewall yes` (titer.conf(5)) the rule is not written by hand: `titer system apply`, as root, loads the rules of the configured listeners into the pf anchor `titer` (`divert-to` the listener's address, which must be an address of this machine, not any and not loopback), sets the forwarding sysctls and records both in /var/db/titer-system/changes.json; `titer system undo` takes them back. /etc/pf.conf needs the line `anchor "titer"` once (the apply refuses without it and names it); titer never edits pf.conf. Without `firewall` titer loads and removes nothing in pf itself. An IPv6 listener needs its own `divert-to ::1 port ...` rule (OpenBSD has no IPv4-mapped addresses). A `tproxy` listener is diverted the same way; its `keep_client_ip` (the server sees the client's address) needs titer to run as root (no `user`) and a `divert-reply` rule for the answers to that address (pf.conf(5)). The rule words `mark N` and `dev IFNAME` choose the routing table of the upstream connection (SO_RTABLE, rdomain(4)): `mark` names the table, `dev` takes the table of the interface's rdomain and the route of that table to the destination must leave through the interface; a rule with both is refused (titer.conf(5)).

QUIC on OpenBSD: a `quic` listener takes the UDP of `firewall_quic_ports` from the anchor's `divert-to` rule (the listener's address, never any), and the original destination of each datagram comes with it. The replies leave from a socket bound to that destination, which needs SO_BINDANY, which only root may set; titer-opener(8), a root daemon of its own, makes those sockets and hands them to titer, whether titer runs as `_titer` or as root. It is not enabled by the package. It loads a guard of its own into the pf anchor `titeropener` before it serves (titer-opener(8), GUARD), and does not start when pf is not enabled or when /etc/pf.conf lacks the line `anchor "titeropener"`, which is added once (titer never edits pf.conf):

```
rcctl enable titeropener
rcctl set titeropener flags -u _titer -p 443 -x 192.168.50.0/24
rcctl start titeropener
```

`-p` lists the ports of `firewall_quic_ports` (an explicit list; titer warns at its start about a port the opener does not give) and `-x` the networks that are never a reply source (the LAN's, the management network); `pkg_scripts` starts it before titer. Without it titer starts and logs at error level that the diverted QUIC flows are dropped until it runs (the clients fall back to TCP). `firewall yes` adds to the anchor the rule that keeps the opener's sockets to the diverted flows; pf rules written by hand need it as well (both families, every port, on the interfaces of titer's rdomain, 0 unless `rcctl set titer rtable` names another; before any rule that tags):

```
match out on rdomain 0 from (em0) tag titer_own        # once for each interface of titer's rdomain
block return out quick on rdomain 0 inet  proto udp ! received-on any ! tagged titer_own
block return out quick on rdomain 0 inet6 proto udp ! received-on any ! tagged titer_own
```

(`(em0)` follows the interface's addresses, so the router's own UDP from an address it gets later passes; pf's `self` would hold the addresses of every rdomain.) This machine serves no UDP of its own on a port of `-p`: the opener's guard refuses it (titer logs a quic or dns listener of its own on such a port at its start). A flow diverted to an address of this machine is dropped: the opener never binds one of its addresses, and never connects a socket to an address of titer's own rdomain.

titer does not query pf (that needs root and /dev/pf), so neither `titerctl status` nor `titer -t` reports the diverting rules. They are checked by hand: `doas pfctl -sr` (with `-a NAME` for rules in an anchor) lists the loaded rules, and the address and port of each `divert-to` must be those of a `transparent` or `tproxy` listener of titer.conf (`doas pfctl -a NAME -vsr` adds each rule's evaluations, packets and states).

While titer is not running (stopped, or ended by a crash) a connection that pf diverts finds no listener and is refused at the router (the client gets a reset); it is not forwarded around titer, and the server receives nothing. After a crash titer-supervise starts titer again one second later, and the diverted connections are served again once titer has opened its listeners; after `rcctl stop titer` they stay refused until `rcctl start titer` (the pid file left by a crash is no obstacle). Traffic that pf passes without `divert-to` is not affected by titer's state.

**Several instances.** As `titer@NAME` on Linux, a symbolic link `/etc/rc.d/titer_NAME` to `/etc/rc.d/titer` (`ln -s titer /etc/rc.d/titer_NAME`) is the service `titer_NAME` (rc.d(8) names a service by its script) with `/etc/titer/NAME.conf`; each instance has its own supervisor, and its titer.conf names its own listeners, `admin_socket` and `pid_file`:

```sh
doas ln -s titer /etc/rc.d/titer_lab
doas rcctl enable titer_lab
doas rcctl start titer_lab
```

The package does not remove such links.

**Log rotation.** The default `access_log syslog` goes to syslogd, whose files the entries of the base system rotate. An access log written to a file is rotated by newsyslog(8) with the line of /usr/local/share/examples/titer/newsyslog.conf added to /etc/newsyslog.conf (OpenBSD reads no directory of entries): the file is renamed and `rcctl reload titer` is run, and titer opens the log again in its directory. The entry names no pid file: /var/run/titer belongs to `_titer`, and a pid written there would choose the process that root signals.

## FreeBSD

titer builds on FreeBSD 15 from the source tree, with GNU make and the base compiler (clang), and links only libc. Every feature is built on FreeBSD. The binary upgrade is made through titer-supervise (below), since titer in capability mode starts no program. The features `firewall` and `quic` are built with pf (below): with pf (below): a quic listener takes the UDP of `firewall_quic_ports` from the anchor's `rdr-to` and reads each flow's original destination from pf's state; on a port above 1023 its flows reply from sockets of their own, on a reserved port through the listener (tests/freebsd/test_quic_pf.sh checks both, in vnet jails).

`seccomp yes` (the default) is capability mode (Capsicum) on FreeBSD: after the user switch titer enters it and reaches no path and no network address by itself. A helper process forked just before (`titer: sandbox helper` in ps, ended with titer) opens the files, connects the upstreams and resolves the names for it, within the paths of `landlock` (titer.conf(5)). A reload that names a file in a directory that was not in titer.conf at the start needs a restart, as under unveil(2) on OpenBSD. tests/freebsd/test_capsicum.sh checks it as root.

```sh
pkg install gmake bash
gmake
gmake test                 # the unit tests and the feature test
doas pw groupadd titer
doas pw useradd titer -g titer -d /nonexistent -s /usr/sbin/nologin -c "titer router"
doas gmake install-freebsd
doas chown -R titer:titer /usr/local/etc/titer
doas sysrc titer_enable=YES
doas service titer start
```

`install-freebsd` installs titer, titerctl and titer-supervise in /usr/local/sbin (titer.conf and rules.conf only where neither a file nor a link has the name, by install(1), so that a link of `titer` in its directory is never written through), the manual pages in /usr/local/share/man, the rc(8) script `/usr/local/etc/rc.d/titer`, and `/usr/local/etc/titer/titer.conf` (the shipped configuration with its run directory in /var/run/titer and `error_log syslog`) and `rules.conf`, each only where it does not exist yet (hier(7): the configuration of a program outside the base system lives under /usr/local/etc). The script starts daemon(8) as root, which writes its pid file `/var/run/titer.pid` (root's, in a directory only root writes, so that stop, reload and upgrade trust no file the service's user may change), and starts titer-supervise as `titer_user` (default `titer`; `daemon -u`). titer-supervise, started with `--syslog titer`, sends titer's stdout and stderr and its own messages to syslog (daemon.err, tag `titer`, in /var/log/messages), one datagram each, and reads titer's output to its end before it ends, so that the reason of a start titer refused is logged (daemon(8)'s own syslog lost these last lines about one start in three). Lines that syslogd does not take within 100 ms of a read of titer's output (a full queue under a flood of output) are dropped, and a line `titer-supervise: N line(s) of titer's output dropped: syslog did not take them in time` follows once syslogd takes lines again; the restarts of titer are not held up by such a flood. titer-supervise runs in capability mode after its set-up; titer is started, and the lines sent to syslog, by a launcher it makes before, out of capability mode (a child of a process in capability mode is in it too); what `titer -t` and `titer system apply` print when the script runs them (a refused titer.conf, a plan to accept with `--accept`) is shown and sent to syslog with the same tag. Each start makes /var/run/titer (emptied at boot by cleanvar) again, `titer_user`'s, mode 750. The steps the script runs as `titer_user` (`titer -t` at a start, reload, upgrade and `configtest`, `titer system needs-root`, and the read of titer's `pid_file` while an upgrade waits) are started by `titer system run-as` (titer(8)) with `env -i` and `PATH` alone: in a session of their own without a controlling terminal, with nothing of root's environment, at most 300 s (5 s for the `pid_file`), their output through a file of root's shown in printable ASCII; su(1) of FreeBSD keeps root's session, terminal and, with `-m`, environment, so that a process of `titer_user` traced by another could have typed into root's shell (TIOCSTI). `configtest` run by another user than root runs `titer -t` as that user. `service titer enable` and `disable` set `titer_enable` (a disabled service starts only with `onestart`); `service titer status` answers root from the pid file and any other user from the daemon(8) process of the service (root's, by its title `titer-daemon`, `titer-NAME-daemon` for a profile). titer-supervise starts titer and starts it again one second after an end that was not asked for (as `Restart=always` of the systemd unit; a clean exit, `titerctl drain`, and a titer.conf refused at a start are final), and makes the binary upgrade: `service titer upgrade` checks titer.conf, runs `titer system apply` as a reload does, sends SIGUSR2 and waits up to 30 s for titer's own `pid_file` to name a new titer (it prints the new pid, or says that the titer before goes on and exits 1; that file is only read, never signalled; for a service whose titer-supervise, the child of the daemon(8) of the root pid file, does not run, it says `not running` and checks and applies nothing), `titerctl upgrade` asks titer directly; a `pkg upgrade` of the package runs `service titer upgrade` for each titer of the script that runs (post-install with `PKG_UPGRADE=true`), as the Linux packages hand a running titer the new binary; titer hands its listening sockets to titer-supervise, which starts the new /usr/local/sbin/titer as its own child, and the old titer drains. `service titer reload` checks titer.conf (`configtest`) and sends SIGHUP; both signals go to the titer-supervise child of the daemon(8) of the pid file, which passes them to titer. `service titer stop` ends daemon(8), which passes SIGTERM to titer-supervise; it passes it to titer (and to an old titer still draining) and ends after them. A titer started by the script of a version before titer-supervise is stopped with `service titer stop` before the package update and started after it. `titer_user=root` in rc.conf starts titer as root, so that it opens ports below 1024 and switches to the `user` of titer.conf. `titer_profiles="a b"` runs one titer for each `/usr/local/etc/titer/NAME.conf`.

A `transparent` (or `tproxy`) listener takes the connections that a pf(4) `rdr-to` rule redirects to it, and reads the destination each client asked for from pf's state (DIOCNATLOOK on /dev/pf, opened read-only by titer at its start as root, before it switches to `user`). pf's `divert-to` of FreeBSD is divert(4), which does not deliver to a listening socket. With titer on 127.0.0.1:3129 and the clients on em1, in /etc/pf.conf:

```
rdr pass on em1 inet proto tcp to port { 80 443 } -> 127.0.0.1 port 3129
```

For IPv6 the target is an address of the interface itself, written `(em1)`: the kernel drops an IPv6 packet redirected to ::1 that arrives on another interface (a loopback destination outside its scope), and a listener on [::] takes it there (`rdr pass on em1 inet6 proto tcp to port { 80 443 } -> (em1) port 3129`). `titer system apply` writes its IPv6 rules this way.

`sysrc pf_enable=YES; service pf start`. titer must be started as root for /dev/pf: the rc script does so by itself for a listener below port 1024 (the recommended 299 under `firewall yes`) with `user titer` in titer.conf (`titer system needs-root`, run as `titer_user`, decides; TITER_SERVICE_USER=titer is set, titer opens /dev/pf and switches to `titer` for good before it reads anything, a helper of root's binding the ports below 1024 alone, and titer refuses a titer.conf naming another user); for a port of 1024 or above `titer_user=root` is needed, with `user titer` in titer.conf. Without /dev/pf it logs at its start that the original destinations are not readable, and the redirected connections fail. tests/freebsd/test_pf_transparent.sh checks this with two vnet jails.

`firewall yes` (titer.conf(5)) has `titer system apply` write these rules itself, into the pf anchor `titer`, and set `net.inet.ip.forwarding` for `forwarding`; the rc(8) script runs it as root before titer starts and at `service titer reload`, and `service titer stop` takes it back (titer(8), SYSTEM CHANGES; the journal is /var/db/titer-system/changes.json; the forwarding stays until `titerctl undo`, as on Linux). `titerctl changes` and `titer system status` list the recorded changes; the removal of the package takes them all back (`titer system undo` in pre-deinstall), a `pkg upgrade` keeps them. titer never edits pf.conf: /etc/pf.conf calls the anchor with one line, placed before the rules that pass or block the traffic of the clients' interfaces, and pf is enabled:

```
anchor "titer"
pass all
```

`titer system show` prints the anchor's rules without changing anything. With `firewall_forward deny` the refused connections are logged to pflog0 (`sysrc pflog_enable=YES; service pflog start`), which titer reads through bpf(4) when it starts as root (`titer_user=root`). tests/freebsd/test_system_apply.sh checks apply, the guard, the counting and the undo with three vnet jails.

`mark N` of a rule is, on FreeBSD, the routing table (FIB) of the connection to the destination (SO_SETFIB, as setfib(1)) in place of the packet mark of Linux: N from 0 to `net.fibs` - 1, a larger one refused when the rules are read (`sysctl net.fibs=2`, or `net.fibs` in /boot/loader.conf). An interface given `ifconfig IF fib 1` has its connected routes in FIB 1 only, so `mark 1` reaches a network that the other connections do not (tests/freebsd/test_fib_mark.sh). `dev IFNAME` takes the routing table (FIB) of the interface (`ifconfig IFNAME fib N`) and makes the connection only when the route of that table to the destination leaves through the interface; the source address is then the system's choice for that route, an address of the interface. A missing interface, one that is down, one without an address of the destination's family, and a route through another interface or none fail the connection (`connect-failed`, the reason `dev: ...` in titer's log). `dev` and `mark` both choose the table, so a rule with both is refused (tests/freebsd/test_dev.sh). The route is read by the sandbox helper, as capability mode opens no routing socket.

## Container image

`make container` builds the image `titer:VERSION` from packaging/container/Dockerfile: titer linked statically against musl on Alpine, in an image that holds nothing else (under 1 MB: no shell, no package manager). It runs as uid 65532 and needs no capability. Its configuration (packaging/container/titer.conf) is an HTTP proxy on port 3910 and a SOCKS5 proxy on port 1080 for logged-in clients (a SOCKS 4 or 4a request gets reply 91 and `auth-required`: SOCKS 4 has no password), no admin endpoint (on the container's loopback the proxy's clients could reach it through the proxy unless a `dst` rule denies it; for a scraper, `admin 0.0.0.0:9180` with `admin_users`), the control socket `/run/titer/titer.sock` for `titerctl` and the health check, titer's messages on stderr and the access log (JSON) on stdout, so `docker logs` shows both. The logins are a file of `user:password` lines mounted at `/etc/titer/proxy_users`; without it titer does not start (a proxy on all addresses without logins would be open to everyone who reaches the port). The rules are `/etc/titer/rules.conf` (packaging/container/rules.conf): no destination on loopback or link-local addresses (`dst 127.0.0.0/8,::1/128,169.254.0.0/16,fe80::/10 -> deny`, so also no cloud metadata service), everything else allowed; a mounted file replaces it, and so does a mounted `/etc/titer/titer.conf` the whole configuration. `/etc/titer/examples` holds the example configurations of the `full` features (section "The example configurations"); `docker run --rm titer:1.0.0 -t -c /etc/titer/examples/elite.conf` checks one.

```
docker run -d --name titer --cap-drop ALL --security-opt no-new-privileges --read-only \
    --tmpfs /run/titer:uid=65532,gid=65532,mode=0750 \
    -v ./proxy_users:/etc/titer/proxy_users:ro \
    -p 3910:3910 -p 1080:1080 titer:1.0.0
curl -x http://alice:s3cret@127.0.0.1:3910 https://example.com/ -o /dev/null -w '%{http_code}\n'
docker exec titer titerctl stats
docker kill -s HUP titer            # reload configuration and rules
```

The logins file has to be readable by uid 65532 (titer warns at every start and reload when it is readable by others; `chown 65532 proxy_users; chmod 600 proxy_users` on the host avoids that). The image's health check is `titerctl stats`. `docker stop` (SIGTERM) closes the listeners and connections and ends titer with exit status 0 (`docker exec titer titerctl drain` instead ends it once its connections have finished). A binary upgrade (SIGUSR2) does not apply: titer is the container's only process, and a new version is a new container.

Transparent and tproxy listeners take the traffic that the host's nftables rules redirect, so they need the host's network (`--network host`). A tproxy listener, `keep_client_ip`, `mark` and `dev` rules need CAP_NET_ADMIN or CAP_NET_RAW, which `--cap-add` gives only to root in a container, not to uid 65532. Such a container runs as root with those capabilities and the ones for the user switch, and with `user titer` in its titer.conf: titer opens its sockets, becomes uid 65532 and keeps only the capabilities its configuration needs (titer.conf(5) `user`):

```
docker run -d --name titer --network host --user 0 --cap-drop ALL \
    --cap-add NET_ADMIN --cap-add SETUID --cap-add SETGID --cap-add CHOWN \
    --read-only --tmpfs /run/titer -v ./titer.conf:/etc/titer/titer.conf:ro ... titer:1.0.0
docker exec --user 65532 titer titerctl stats
```

With `--network host`, and in a Kubernetes pod whose containers share one network namespace, the container's loopback is that of the host or the pod: a logged-in proxy client reaches every service listening there through the proxy unless the rules deny it: the image's rules deny loopback and link-local destinations; a mounted rules file needs the same `dst` rule (titer.conf(5) `dst`, handbook chapter 4).

A reverse or sni listener behind a load balancer takes the clients' addresses from the PROXY protocol (docs/ADMIN.md).

The packages and the image are built from the source tree (section "Building the packages").

## Licence

titer is free software, Copyright (c) 2026 Arthur Tumanyan, licensed under the GNU Affero General Public License, version 3 only (the file LICENSE); the name and the mark of titer are trademarks (TRADEMARKS.md). THIRD-PARTY-NOTICES lists the third-party components of the binaries and the handbook and reproduces their licence texts: the JA4 specification and the SipHash reference implementation, musl libc in the static binaries and the image. `titer --licences` prints LICENSE and THIRD-PARTY-NOTICES from texts built into the binary, so a binary on its own (a static binary, one copied out of a package) carries them. Where each format puts the two files:

| Format | LICENSE | THIRD-PARTY-NOTICES |
|---|---|---|
| deb (`titer`, `titer-doc`, `titer-monitoring`) | the last paragraph of `/usr/share/doc/PACKAGE/copyright` (machine-readable, `License: AGPL-3.0-only`) | `/usr/share/doc/titer/` (`titer`), `/usr/share/doc/titer-doc/` (`titer-doc`) |
| RPM | `/usr/share/licenses/PACKAGE/` (`%license`) | `/usr/share/licenses/PACKAGE/` (`titer`) |
| apk | `/usr/share/licenses/PACKAGE/` | `/usr/share/licenses/PACKAGE/` (`titer`, `titer-doc`) |
| OpenWrt (every variant) | `/usr/share/doc/titer/` | `/usr/share/doc/titer/` |
| container image | `/usr/share/doc/titer/` | `/usr/share/doc/titer/` |
| static binaries | beside them (`LICENSE`, in SHA256SUMS) | beside them (`THIRD-PARTY-NOTICES`, in SHA256SUMS) |

The package metadata names the licence by the SPDX identifier `AGPL-3.0-only`: the RPM `License`, the apk `license` and the OpenWrt `PKG_LICENSE` of `titer` and `titer-monitoring`; the image's label `org.opencontainers.image.licenses` is `AGPL-3.0-only AND MIT` (musl).

The installed binary of every format carries no symbol table and no debug information: the deb and the RPM (the debug information is moved into packages of its own, section "Debug packages"), the apk, the OpenWrt packages (sstrip), the images and the static binaries. packaging/check-stripped.sh checks each with `readelf -S` in the package tests.

## Debug packages

The deb and the RPM are built with the flags of the distribution (`dpkg-buildflags`; `%{optflags}` and `%{build_ldflags}`): debug information, the hardening set and a build ID. The packaging tools of the distribution (`dh_strip`, rpm's debug information step) then move the debug information out of the binary into packages of their own; neither the packaging files nor `make install` strip anything. `titer` runs the same with or without them.

| Format | Package | Holds |
|---|---|---|
| deb | `titer-dbgsym` (`titer-dbgsym_1.0.0_amd64.deb` on Debian, `titer-dbgsym_1.0.0_amd64.ddeb` on Ubuntu) | the debug information of `/usr/sbin/titer`, as `/usr/lib/debug/.build-id/XX/REST.debug` (named after the binary's build ID) |
| RPM | `titer-debuginfo` | the same, under `/usr/lib/debug` |
| RPM | `titer-debugsource` | the sources the debug information names, under `/usr/src/debug` |

`titer-doc` and `titer-monitoring` hold no binary and have no debug package. A debug package fits exactly the build of `titer` it was made with (the same version, revision and architecture). Beside an installed `titer`:

```
apt install ./titer-dbgsym_1.0.0_amd64.deb
apt install ./titer-dbgsym_1.0.0_amd64.ddeb
dnf install ./titer-debuginfo-1.0.0-1.fc45.x86_64.rpm ./titer-debugsource-1.0.0-1.fc45.x86_64.rpm
```

(the first line on Debian, the second on Ubuntu, the third on Fedora and the RHEL family). gdb then finds the debug information by the build ID, for the program and for a core file of it alike:

```
gdb -batch -ex 'info line main' /usr/sbin/titer
```

answers with the line of `src/main.c`, and `list main` prints the source where `titer-debugsource` is installed (on Debian and Ubuntu gdb reads the sources from an unpacked source tree, `directory PATH`).

A deb built with `DEB_BUILD_OPTIONS=nostrip` keeps the debug information in `/usr/sbin/titer` and makes no `titer-dbgsym`; `noopt` builds without optimization (`-O0`).

## Static binaries

`make cross` builds titer linked statically against musl, one file with every feature of `full` and nothing needed on the target, for x86_64, aarch64, armv7 (any ARMv7-A processor, soft float), mipsel and mips (MIPS32r2, big-endian): `build/release/titer-VERSION-linux-ARCH`, with LICENSE and THIRD-PARTY-NOTICES beside them and the checksums of all in `build/release/SHA256SUMS`. Such a binary is installed by hand, for example:

```sh
sha256sum -c --ignore-missing SHA256SUMS
install -m 755 titer-1.0.0-linux-aarch64 /usr/local/sbin/titer
ln -s titer /usr/local/sbin/titerctl
```

The configuration of the packages comes beside the binaries as `titer-VERSION-etc.tar.gz` (`make config-tarball`; in SHA256SUMS too): `etc/titer` with the default titer.conf and rules.conf and the examples of the binaries' features (section "The example configurations"), and `etc/logrotate.d/titer`, owned by root. On a machine without them it is unpacked at the root (`tar -C / -xzf titer-1.0.0-etc.tar.gz`); over an existing `/etc/titer` it would replace changed files, so there it is unpacked elsewhere and compared. The service file and user are then set up as described for the packages above (packaging/systemd, packaging/openrc); `make install-systemd install-config` installs them from a source tree.

```
systemctl status titer
titerctl stats
curl -x http://127.0.0.1:3910 https://example.com/ -o /dev/null -w '%{http_code}\n'
journalctl -t titer -n 5
```

## titer-monitoring

`titer-monitoring` ties the local titer to Prometheus and Grafana: a scrape configuration for titer's admin endpoint with a login of its own, the alert rules of handbook chapter 17, Grafana's data source and the titer dashboard as Grafana's home page, and two services that run them as the system user `titer-monitoring`, both on loopback. The installation starts nothing; `titer-monitoring enable` (titer-monitoring(8)) writes the logins and starts both, at every boot from then on, `titer-monitoring disable` stops them. The distribution's own Prometheus and Grafana services are neither used nor changed.

| Path | What |
|---|---|
| `/usr/sbin/titer-monitoring` | `enable`, `disable`, `status`, `setup-repo` (and `exec`, which the services run) |
| `/etc/titer-monitoring/titer-monitoring.conf` | the addresses: Prometheus `127.0.0.1:9095`, Grafana `127.0.0.1:3000`, titer's admin endpoint `127.0.0.1:9180`; Prometheus's retention (15 days); Grafana's APT repository and the fingerprint of its key for `setup-repo` |
| `/etc/titer-monitoring/prometheus.yml`, `alerts.yml` | the job `titer` (every 15 s, the login `prometheus`), the alert rules |
| `/etc/titer-monitoring/grafana.ini`, `grafana/provisioning/` | Grafana without sign-up, anonymous access, update checks or plugin downloads; the data source and the dashboard provider |
| `/usr/lib/systemd/system/titer-prometheus.service`, `titer-grafana.service`, `titer-monitoring.target` | the services and the target `enable` turns on (systemd); Alpine: `/etc/init.d/titer-prometheus`, `/etc/init.d/titer-grafana` |
| `/usr/lib/sysusers.d/titer-monitoring.conf` | the user `titer-monitoring` (Alpine: the pre-install script) |
| `/var/lib/titer-monitoring/` | made by the services: Prometheus's samples, Grafana's database |
| `/usr/share/titer-monitoring/dashboards/titer.json` | the dashboard (handbook chapter 17, "Logs and Grafana"); at each start of `titer-grafana` it is copied into `/var/lib/titer-monitoring/grafana/dashboards`, which Grafana shows in its folder `titer-monitoring`. |

Prometheus listens on 9095, not on its usual 9090: Debian and Ubuntu start the service of their package `prometheus` on 9090 (on every address) when it is installed. That service is not needed by `titer-monitoring`; `systemctl disable --now prometheus` stops it. Prometheus and Grafana come from the distribution where it has them:

| System | Prometheus | Grafana |
|---|---|---|
| Fedora | the package `prometheus`, a weak dependency (installed with `titer-monitoring` by default) | the package `grafana`, a weak dependency |
| Rocky Linux 9, AlmaLinux 10 (the RHEL rebuilds) | the package `prometheus` of EPEL (`dnf install epel-release` before `titer-monitoring`), a weak dependency | the package `grafana` of AppStream, a weak dependency |
| Debian 12, 13, Ubuntu 24.04, 26.04 | the package `prometheus`, a recommended dependency (installed by default) | none in the distribution: Grafana's APT repository (below), from which `grafana` is a recommended dependency as well |
| Alpine | the package `prometheus` (community), a dependency | the package `grafana` (community), a dependency |

On Debian and Ubuntu, `titer-monitoring setup-repo` (as root, after the installation of `titer-monitoring`) adds Grafana's APT repository and installs whichever of `prometheus` and `grafana` is missing:

```
apt install ./titer-monitoring_1.0.0_all.deb
titer-monitoring setup-repo
```

`setup-repo` downloads `https://apt.grafana.com/gpg.key` and writes it into `/etc/apt/keyrings/grafana.gpg` only when the file holds exactly one key and its fingerprint is `GRAFANA_APT_KEY_FPR` of `/etc/titer-monitoring/titer-monitoring.conf` (`B53AE77BADB630A683046005963FA27710458545`, Grafana Labs' key since 2023); a key with another fingerprint is refused and nothing is written. The repository goes into `/etc/apt/sources.list.d/grafana.list`, restricted to that key with `signed-by`. A source of apt that names `apt.grafana.com` already is used as it is, and with both programs installed nothing is done. curl, gpg and ca-certificates are installed first where they are missing. The same steps by hand:

```
apt-get install curl gpg ca-certificates
mkdir -p /etc/apt/keyrings
curl -fsSL https://apt.grafana.com/gpg.key | gpg --dearmor > /etc/apt/keyrings/grafana.gpg
gpg --show-keys /etc/apt/keyrings/grafana.gpg    # B53AE77BADB630A683046005963FA27710458545
echo 'deb [signed-by=/etc/apt/keyrings/grafana.gpg] https://apt.grafana.com stable main' > /etc/apt/sources.list.d/grafana.list
apt-get update
apt-get install grafana
```

When Grafana Labs replace their key, its fingerprint, compared with Grafana Labs' own announcement, is set as `GRAFANA_APT_KEY_FPR` in titer-monitoring.conf.

No package script downloads anything; only `setup-repo`, run by the administrator, does. Without Grafana `titer-monitoring enable` refuses (`no grafana program`, naming `setup-repo`), and a machine without either uses the containers of packaging/monitoring instead (handbook chapter 17, "Files"). Then, with titer's admin endpoint turned on (the two commented lines of titer.conf, section "What the package installs"), as root:

```
sed -i 's|^#   admin 127.0.0.1:9180$|admin 127.0.0.1:9180|; s|^#   admin_users |admin_users |' /etc/titer/titer.conf
titer-monitoring enable
systemctl restart titer          # Alpine: rc-service titer restart
titer-monitoring status
```
```
titer-prometheus  active   enabled  http://127.0.0.1:9095
titer-grafana     active   enabled  http://127.0.0.1:3000
titer target      up       127.0.0.1:9180
```

`enable` adds the login `prometheus` with a random password to `/etc/titer/admin.users` (made for the user `titer`, mode 0600, when it does not exist; an existing login of that name is taken as it is), copies the password into `/etc/titer-monitoring/titer.password` and makes Grafana's `admin` password once in `/etc/titer-monitoring/grafana-admin.password` (both mode 0640, group `titer-monitoring`); without an `admin` line in titer.conf it names the two lines titer needs. A new admin endpoint takes the restart of titer; a login added to an existing endpoint takes a reload, which `enable` does. From another machine Grafana is reached through SSH (`ssh -L 3000:127.0.0.1:3000 HOST`, then http://127.0.0.1:3000/).

An upgrade keeps changed files of `/etc/titer-monitoring` (dpkg conffiles, `%config(noreplace)`, apk's `/etc`) and the passwords; the dashboard in `/usr/share/titer-monitoring` is the package's and is replaced. Services that run are restarted by the upgrade (try-restart: the deb's postinst, the RPM's `%postun`, the apk's post-upgrade script), so they run with the new files; stopped ones stay stopped. The removal takes the login `prometheus` out of titer's `admin.users` when `enable` added it (`enable` notes that in `/etc/titer-monitoring/login-added`) and its password is still the one of `titer.password`; a login the administrator wrote or changed stays. Then it stops both services; `apt purge titer-monitoring` also removes the two passwords and `/var/lib/titer-monitoring` (the RPM and apk leave them).

`titer-monitoring` is not built for OpenWrt: a router's titer is scraped by a Prometheus on another machine across a management network (handbook chapter 17, "Files"). Beside the container image the same files run in the Docker Compose stack of packaging/monitoring.

## Upgrades

The command of each system, the copy of /etc/titer made first and the checks afterwards (the build line `VERSION-N` of `titer -V`, `1.0.0-56` on every system) are in handbook chapter 16, "Updating the package by hand". An upgrade of the package keeps the service running: the package tells the running titer to start the new binary (SIGUSR2, docs/ADMIN.md "Binary upgrade and configuration changes without dropped connections"; on Alpine the post-upgrade script runs `rc-service titer upgrade`). The new process takes over the listening sockets and the old one ends when its connections have; no connection is refused or cut, and neither systemd nor OpenRC restarts the service. Running instances of `titer@.service` are handed the new binary the same way, and removal stops them. Under systemd a unit started from other unit files than those installed now (the package changed the unit or a drop-in, or the start predates the record of its files in `/run/titer-unit`) is restarted instead (`systemctl try-restart`), since systemd applies a unit's sandbox, capabilities and limits only at a start; a configuration the new binary refuses keeps the running titer (handbook chapter 16, "A changed unit"; RPM: from upgrades away from a version with this rule). A changed `/etc/titer/titer.conf` or `rules.conf` is kept (RPM writes the new default next to it as `.rpmnew`, dpkg asks or keeps the old one, apk writes `.apk-new`). OpenWrt is the exception: there an upgrade restarts titer (section "OpenWrt").

## Removal

| | Fedora | Debian, Ubuntu | Alpine |
|---|---|---|---|
| purge | (none) | `apt purge titer`: also the package's files in `/etc/titer`, `/var/lib/titer` and `/var/log/titer` (and the licence at the earlier default `/etc/titer/licence`, see below); files made in `/etc/titer` by hand (such as `NAME.conf` of an instance) are kept | (none) |
| remove | `dnf remove titer`: service stopped, program and units removed, `/var/lib/titer` and `/var/log/titer` removed; changed configuration files are kept as `.rpmsave` | `apt remove titer`: service stopped, program and units removed, `/etc/titer` kept; `apt remove titer-doc` for the documentation | `apk del titer titer-openrc titer-doc`: service stopped, program and script removed, `/var/lib/titer` and `/var/log/titer` removed once the apk transaction is over; changed configuration files kept, unchanged ones removed |

OpenWrt: `opkg remove titer` (24.10) or `apk del titer` (25.12) stops titer and removes the program, the script, `/var/lib/titer`, `/var/log/titer` and the package's directories once empty; changed configuration files are kept, unchanged ones removed. An upgrade keeps all of it.

Every removal also takes back the system changes titer recorded in /var/lib/titer-system/changes.json (`titer system undo`, titer(8) "SYSTEM CHANGES"): the nftables table `inet titer` and the policy routing of `firewall yes`, forwarding to its value before. The journal itself goes with the purge (Debian, Ubuntu) or with the removal (Fedora; Alpine and OpenWrt: once it is empty). `titerctl changes` lists them beforehand.

The system user `titer` stays after removal, so that files it owned are never given to a later user with the same uid.

**A configuration the installed titer refuses.** The deb's scripts start `titer.service` (at installation and upgrade, when it is enabled and not running) only after the installed binary has checked the configuration as the unit's user (`titer -t` with the unit's command line). A configuration it refuses leaves the unit stopped: the package step prints `titer: titer.service not started: the installed titer refuses its configuration:`, the refusal, and the way on (titer.conf changed to what this titer takes; then `systemctl start titer.service`). No start fails, so systemd does not start the unit again and again and dpkg reports no `Could not execute systemctl`.

## Building the packages

From a source tree:

| Command | Result |
|---|---|
| `make container` | the image `titer:VERSION` (needs Docker; `docker build --build-arg CHECK=1` also runs the unit tests in the build) |
| `make cross` | the static binaries, LICENSE, THIRD-PARTY-NOTICES and `SHA256SUMS` in `build/release/` (needs Docker and qemu-user with binfmt; each is tested under qemu, docs/DEVELOPER.md "Cross builds") |
| `make dist` | `build/titer-VERSION.tar.gz`, the input of the RPM, apk and OpenWrt builds (published with every release): the files git tracks (in a checkout whose top level is the source tree; an untracked file is never packed), else the source directories (also a tree inside another checkout) |
| `make docker-test` | each package built in a clean container and tested there under systemd or OpenRC (below) |
| `make container-test` | the image built and tested (below) |
| `make openwrt-test` | the x86-64 packages built and tested in OpenWrt booted in qemu (below) |
| `make rpm` | `build/rpm/RPMS/ARCH/titer-VERSION-1.ARCH.rpm`, `titer-debuginfo-…` and `titer-debugsource-…` beside it (section "Debug packages") and `build/rpm/RPMS/noarch/titer-monitoring-VERSION-1.noarch.rpm`, no source RPM (`rpmbuild -bb`; needs `rpm-build`, `systemd-rpm-macros`) |
| `make deb` | `build/pkg/titer_VERSION_ARCH.deb`, `build/pkg/titer-dbgsym_VERSION_ARCH.deb` (`.ddeb` on Ubuntu; section "Debug packages"), `build/pkg/titer-doc_VERSION_all.deb` and `build/pkg/titer-monitoring_VERSION_all.deb` (needs `debhelper`) |
| `make apk` | `build/pkg/titer-VERSION-r0.apk`, `titer-openrc-…`, `titer-doc-…`, `titer-monitoring-…` (on Alpine, needs `alpine-sdk` and a key from `abuild-keygen -a`; `NOCHECK=1` leaves out `make test`) |
| `make openwrt` | `build/openwrt/SDK/` for each `OPENWRT_SDKS` tag of the `openwrt/sdk` images (default x86-64 for 24.10 and 25.12, ramips-mt7621, ath79-generic, mediatek-filogic and armsr-armv7 for 24.10): the three packages, the unstripped binaries and the target's musl loader (needs Docker; packaging/openwrt-build.sh, which sets `PKG_HASH` to the hash of `make dist`) |

The package builds run `make test`. `make install-package DESTDIR=...` installs what the RPM and the deb contain, with the paths given as `PREFIX`, `SBINDIR`, `SYSCONFDIR`, `DOCDIR`, `UNITDIR` and `SYSUSERSDIR`; the APKBUILD (packaging/alpine) takes `install install-config install-doc install-openrc`. `make install-monitoring` with `install-monitoring-systemd` or `install-monitoring-openrc` installs the files of `titer-monitoring` with the same variables (an existing configuration file is kept).

### Package tests

`make docker-test` (packaging/docker-test.sh; `IMAGES="fedora:latest debian:13"` picks images, `CHECK=0` skips `make test` in the build, `LINT=0` the package checks below) builds the package of each image (default `fedora:latest`, `ubuntu:24.04`, `ubuntu:26.04`, `debian:12`, `debian:13`, `alpine:latest`; the RHEL rebuilds `almalinux:10` and `rockylinux/rockylinux:9` are taken by the same dnf branch) in a clean container, then installs it in a second container of that image whose init is systemd (Alpine: busybox init with OpenRC) and runs packaging/test-installed.sh there (packaging/test-installed-openrc.sh on Alpine): the user and files, the licence and the third-party notices where section "Licence" puts them, byte for byte the source's, and `titer --licences` (on Debian and Ubuntu first `titer` alone, without the guides and the handbook, then `titer-doc`; after the purge of both nothing is left in `/usr/share/doc/titer`), the shipped configuration, `/etc/titer/examples` (exactly the set of `make list-examples`, each file a configuration file of the package, modes 0644 and 0755, an example passing `titer -t`, a changed one kept by the upgrade), the service start as user `titer`, `titerctl stats`, requests through the HTTP proxy and through the SOCKS listener with SOCKS5, SOCKS 4 and SOCKS 4a, the access log in the journal, a reload, the shipped logrotate file (rotation, a new access log after the reload, nothing written to the rotated file), an upgrade (reinstallation) handed over by SIGUSR2 without a restart, removal with the changed configuration kept, and purge. `PLATFORM=linux/arm64` with an `arm64v8/` image (`PLATFORM=linux/arm64 make docker-test IMAGES=arm64v8/debian:13`) runs the same build (`make test`, lintian) and test for arm64 under qemu-user (docs/DEVELOPER.md "Packages for arm64"); there the package checks pass (installation, user, files, `titer -V` and `-t`) and the service does not start (titer's seccomp filter cannot be installed under qemu-user), so its checks fail. On Alpine the test also checks the package signature, the capabilities and no_new_privs of the running titer, titer's messages in syslog, `rc-service titer upgrade` and stop, and an upgrade from release r0 to r1 of the same build (made by the build for this test), handed over by the post-upgrade script. A titer started by hand ends after `apk del titer` without `titer-openrc`. For aarch64, `PLATFORM=linux/arm64 make docker-test IMAGES=arm64v8/alpine:latest` builds the apks in `arm64v8/alpine` under qemu-user (`make test` included) and runs the same test there; the service does start under OpenRC (the OpenRC script sets no system call filter of its own, unlike titer.service), and every check passes: for an emulated process `/proc/PID/exe` names the interpreter, `/usr/bin/qemu-aarch64`, so the checks take the process for `/usr/sbin/titer` when that file, not a deleted earlier one, is mapped into it (/proc/PID/maps, same inode). The same packages and test in an `alpine:latest` container on an aarch64 board (Alpine 3.24.4, `--memory=600m`) pass every check, those three included, with titer's seccomp filter in place (`Seccomp: 2` in `/proc/PID/status`), and so does packaging/test-installed-monitoring.sh with Alpine's Prometheus and Grafana there. The containers run with `--privileged`, with systemd-binfmt.service masked (it would unregister the host's binfmt entries, whose directory a privileged container shares; the test fails an image whose container removed one); the test removes what Docker's images add against documentation and service starts (dpkg `path-exclude`, `policy-rc.d`, `tsflags=nodocs`), and adds diffutils to the images of the dnf branch (the RHEL rebuilds' images have no `cmp`, which the checks compare files with).

A third container of each image then runs packaging/test-installed-monitoring.sh (`MONITORING=0` leaves it out): `titer` and `titer-monitoring` installed with Prometheus and Grafana as the section "titer-monitoring" describes (Debian and Ubuntu: Grafana's APT repository added first; Rocky Linux 9 and AlmaLinux 10: EPEL), the files of the package and its configuration files, the dashboard and alert rules of the source tree, promtool accepting the scrape configuration, nothing running or enabled after the installation, `status` 3 and `enable` refused for another user than root; then the admin endpoint turned on, `enable` (the login added once, the password files and modes, the target or runlevel enabled, both services as `titer-monitoring`), Prometheus ready, the target `titer` up with titer's samples and the alert rules loaded, `status` 0; Grafana's health, 401 without a login, the titer dashboard found and fetched by its uid, and a query through its data source answered by Prometheus; neither listening on the container's own address; a wrong password makes the target down and `status` 1, a second `enable` takes the same login and brings it up again; an upgrade (deb and RPM: the package installed again; apk: r0 to r1) keeps the edits of `titer-monitoring.conf` and `prometheus.yml` and the passwords and restarts both running services (new process ids, Prometheus with the edited `scrape_interval`, the target up and Grafana answering again); `disable` stops both and leaves them out of the boot (`status` 3), an upgrade then leaves them stopped; the removal of a running one leaves no process of the user, takes out the login `enable` added (admin.users still titer's, mode 0600, the marker gone), titer keeps running; installed again with a login the administrator wrote, `enable` takes it and the removal keeps it; and on Debian and Ubuntu the purge removes the passwords and the data; Debian's own prometheus.service is checked to run beside it on 9090 and is stopped as described.

The package build (packaging/container-build.sh) also checks the packages: `lintian --fail-on error,warning --display-info` (no error or warning; debian/titer.lintian-overrides explains the two overrides; on Debian 13 and the Ubuntu releases no info tag either, while the lintian 2.116 of Debian 12 prints two that later releases dropped: `package-supports-alternative-init-but-no-init.d-script` and `spelling-error-in-binary wtH with`, a byte sequence in the binary) and `rpmlint -r packaging/titer.rpmlintrc` (no error; the filters there say why; on RHEL and its rebuilds rpmlint comes from EPEL, and the rpmlint 1.x of EPEL 9 reads the same file with `-f`). Logs and packages are left in `build/containers/IMAGE/`.

`make container-test` (packaging/test-container.sh) builds the image and runs it as shown above (no capabilities, read-only, a tmpfs for the control socket), with a logins file and a rules file mounted: the image size and user, no shell in it, the refused start without logins, uid 65532 and no capabilities in the running process, seccomp and Landlock in place, 407 without a login and answers with one through both proxies, nothing for a proxy client on the container's loopback (no admin endpoint, a connection to titer itself refused as a loop; with the image's own rules, loopback, `localhost` and 169.254.169.254 denied by `dst`), a denied host of the mounted rules, the access log in `docker logs` (stdout) and titer's messages on stderr, `docker exec … titerctl stats`, the health check, a reload by SIGHUP with the access log still written, and `docker stop` within 5 s with exit status 0. The proxied requests go to the metrics of a second titer container on a Docker network of the test, so the test needs no network beyond the host.

`make openwrt-test` (packaging/openwrt-test.sh, packaging/openwrt-qemu.py, packaging/test-installed-openwrt.sh; `OPENWRT_RELEASES="24.10.8"` picks releases) builds the x86-64 packages, downloads the release's x86-64 image once (checked against the release's sha256sums), boots it in qemu (with KVM when `/dev/kvm` is writable, in about 15 s; without it in about half a minute) and runs the checks on the serial console: installation with opkg or apk, the user and file modes, the service enabled and running as `titer`, seccomp and the Landlock warning in the log, uhttpd through the HTTP proxy and through the socks listener with SOCKS5, SOCKS 4 and 4a (BusyBox `nc`), the access log in logread, `titerctl stats`, no metrics endpoint as installed, a link at `/var/run/titer` or at `/var/lib/titer` (the journal's directory, made as root's at every start) refused with the directory it names unchanged, a reload by SIGHUP in the same process with a changed rule taking effect, a broken configuration refused on reload and start while the running titer keeps serving, a respawn after SIGKILL, stop and start, the UCI redirect (a connection of the host arrives on br-lan as a LAN client's and is logged by the transparent listener; the table goes with `redirect 0` and on stop), `enabled`, a reinstallation keeping a changed rules.conf, the forward and mini variants, removal and the conflict between the variants; and step `stuck`: each variant refused beside `titer` with nothing left in the package database, on 24.10 opkg's stuck state made with a `titer-mini` without conflicts (its control file edited), `titer` refused there, the recovery above, then the switch both ways. The last step, `feed`, installs `titer` from a signed feed of the built packages (packaging/openwrt-feed.sh) that the driver serves over HTTP to the guest, through a redirection as the download address of a GitHub release answers, with the commands of "The package feed": the index refused without the key, with an index signed by another key and with one changed after its signature, then taken, and `titer` installed from it and running; the feed is signed with keys made for the run, or, with `OPENWRT_USIGN_KEY` and `OPENWRT_APK_KEY` naming the secret key files, with those, checked against packaging/openwrt/titer-feed.pub and titer-feed.pem (`OPENWRT_FEED_TEST=0` leaves the step out). `OPENWRT_STEPS="install stuck"` runs only the steps named. The console of the guest is left in `build/openwrt/x86-64-RELEASE/qemu-console.log`.
