# Changelog

## Unreleased

- The packages are published in an apt repository, the Launchpad PPA `ppa:tumanyan/titer` (Ubuntu 24.04 and 26.04; amd64, arm64, armhf), and in a dnf repository, the Fedora COPR project `atumanyan/titer` (Fedora, EPEL 9 and 10; x86_64, aarch64), each with its debug packages; docs/INSTALL.md "From the PPA" and "From COPR". packaging/test-repos.sh installs from both as the document says, in clean containers.
- A documentation example that needs `systemd-analyze` is skipped where the program is installed but cannot run, as in the package build roots of COPR and Launchpad (RPM release 1.0.0-3).
- One approval of the environment `release` covers a whole release: the PPA and COPR uploads are steps of the job `release`.
- The OpenWrt packages are published with each release as a signed package feed: the opkg index (`Packages`, `Packages.gz`, `Packages.sig`, signed with usign) and the apk index (`packages.adb`) beside the packages, with the public keys `titer-feed.pub` and `titer-feed.pem` (also in packaging/openwrt); docs/INSTALL.md "OpenWrt" has the commands. packaging/openwrt-feed.sh makes the feed, `make openwrt-test` installs titer from one.
- `titer system apply` writes a forwarding sysctl as the number alone and reads the key back: on a kernel whose handler takes the number of `1\n` and leaves the newline (the IPv6 forwarding of Linux 6.12), 1.0.0 refused `forwarding yes` with `sysctl net.ipv6.conf.all.forwarding=1: No such file or directory`.
- The OpenWrt init script makes the journal's directory /var/lib/titer before `titer system apply` and refuses a link there; with 1.0.0 the UCI redirect, a reload and a reinstallation failed with `/var/lib/titer: No such file or directory`.
- docs/INSTALL.md has the section "Raspberry Pi and other ARM boards".

## 1.0.0

- First public release of titer under the GNU Affero General Public License, version 3 only.
- Debug packages for the deb and the RPM, which are built with the flags of their distribution: `titer-dbgsym` (Debian, Ubuntu), `titer-debuginfo` and `titer-debugsource` (Fedora, the RHEL family); docs/INSTALL.md "Debug packages".
- The packages of a release are built by the workflows of the repository; `SHA256SUMS` is signed with the OpenPGP release key, and every file has a build provenance attestation (docs/DEVELOPER.md "Continuous integration and releases"). `make dist` with `SOURCE_DATE_EPOCH` writes a reproducible tarball.
