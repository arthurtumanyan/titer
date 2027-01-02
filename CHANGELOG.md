# Changelog

## 1.1.2

Security and bug fixes, no new features. An update is recommended for every installation that relays connections, and above all for those with a quic listener.

### Before the upgrade

- **With `seccomp yes`, the first start of 1.1.2 is a restart.** The system call filter changed, so a binary upgrade from an older titer that runs with `seccomp yes` is refused once (titer.conf(5) `seccomp`).

### Security

- Relay (Linux): a byte sent as TCP urgent data no longer makes a worker use a whole CPU core, nor stops the connection or cuts off its end. Any client allowed to connect, or a server, could cause this. What follows the byte is now relayed; the urgent byte itself is not.
- TLS over TCP: a second ClientHello, which a server may ask for (TLS HelloRetryRequest), goes on only with the server name, the ALPN protocols and the ECH extension of the first, the one the rules decided on; otherwise the connection is closed (`bad-hello`). Before, a client made for it could name an allowed host first and a denied one second, with a server that takes the change. Clients that follow the TLS standard notice nothing.
- quic listeners: every Initial a client sends on a flow relayed as QUIC is read, also under the connection ID the server chose. It goes on only when it repeats the ClientHello the rules decided on, byte for byte; a second ClientHello goes on only with the server name, the ALPN protocols and the ECH extension of the first. A flow decided as plain UDP relays no QUIC Initial of version 1 or 2, one behind a packet of another version excepted. Before, such Initials went on unread, and a client made for it could reach a name the rules deny. Setups without a quic listener are not concerned.
- quic listeners: a client's Initials under a connection ID shorter than 8 bytes, which a server may choose for its Retry, are read. A client of such a server now gets through at once, and an Initial with another name under such an ID is dropped.
- quic listeners: a datagram with a QUIC packet of version 1 or 2 whose header cannot be read (cut short, a connection ID of more than 20 bytes, a length beyond the datagram) is dropped. Before, such a packet and what came behind it in the datagram went on unread.

### Fixed

- With `seccomp yes`, titer no longer stops at its first lookup of a name, user or group on hosts whose name service uses nss-resolve or nss-systemd of systemd 262, such as Fedora 45.
- Binary upgrades that follow each other within seconds no longer end in a watchdog restart under systemd, which cut the open connections.
- The memory of the rules and lists a reload replaces is given back to the system once no connection uses them (Linux with glibc).
- The lists of a rule with `hostlist` are searched after the rule's other conditions, so that lists in rules of other listeners no longer slow every DNS query.

## 1.1.1

- The tests and documentation examples that failed in other build systems than the release's own pass there: the handbook's `pages_host` example names its DNS upstream (a COPR build root has none in /etc/resolv.conf), and the tests no longer depend on the C library's error texts, on head(1) being its own program or on the version 1.0.0. titer itself is unchanged.

## 1.1.0

This release adds FreeBSD and OpenBSD, closes several ways around the rules, and makes upgrades and dead connections end in bounded time. Some defaults changed: they are listed first, under "Before the upgrade".

### Before the upgrade

- **Firewall listeners need a port below 1024.** With `firewall yes`, a transparent, tproxy or quic listener on port 1024 or above is refused at the start. The shipped configurations use 299.
- **Key file of `client_address hash`:** it must be a regular file of root or titer's user, readable by its owner only. `chmod 600` is run on it before the upgrade; a key file that others can read now stops the start.
- **`drain_timeout` is 30 s by default** (it was 0, a drain without end). Connections still open at the deadline of a binary upgrade are closed and logged as `drained`. `drain_timeout 0` keeps the old behaviour.
- **TCP keepalive is on by default** (`keepalive 60s 10s 3`). A client or server that vanishes ends its connection after about 90 s. `keepalive off` turns it off.
- **`connect_mismatch` now also looks up names on transparent, tproxy, quic and address connections.** With `connect_mismatch yes -> deny` ahead of `* -> allow`, names of content delivery networks whose answers differ between resolvers can count as a mismatch. Such a rule set needs a check before the upgrade.
- **QUIC clients that clear the fixed bit (RFC 9287) are refused.** Browsers fall back to TCP.
- **Forwarded connections that bypass titer are cut** where titer manages the firewall. Port forwards and published container ports are left alone.
- **The journal of system changes moved** to `/var/lib/titer-system`, a directory of root's alone.
- **Package upgrades** restart a running systemd unit whose unit files changed, after the new binary has checked the configuration.
- **Package removal** (rpm, apk, OpenWrt) now deletes `/var/lib/titer` and `/var/log/titer`. Logs that are still needed are copied first.

### Security

- `connect_mismatch` holds where the client chose the destination address: a CONNECT to an address (HTTP proxy, SOCKS5, SOCKS4) and every connection of a transparent, tproxy or quic listener. In 1.0.0 such a connection never counted as a mismatch, so a client could reach any server past an allow-list by naming an allowed host in the TLS hello.
- A CONNECT or SOCKS5 request by name tries another address of that name only when the same rule decides it.
- A ClientHello in a first TLS record whose version is not 3.x is refused. TLS alerts and change-cipher-spec records before a ClientHello are refused too.
- QUIC Initials with the fixed bit 0 or a reserved bit set are refused. Initials of another connection, or of another QUIC version, are dropped.
- HTTP/1 request lines with a tab or other whitespace as a separator, or a version other than HTTP/1.x, are refused.
- Accounting rows are placed by a keyed hash, so that a client cannot choose names that slow every lookup.
- Passwords are left out of errors about source URLs, also when they contain `@` or `/`. A Redis password can come from a file (`?password_file=`, mode 0600 or stricter).
- `titerctl rules show` escapes terminal controls in rule text.
- The admin endpoint overwrites requests and answers before it frees them.
- Landlock rules also apply under systemd before 254 (Debian 12, EL 9).

### FreeBSD

- titer builds and runs on FreeBSD 15, with every feature: kqueue, pf for transparent, tproxy and quic listeners and for `firewall yes`, and capability mode (Capsicum) in place of seccomp and Landlock.
- `gmake install-freebsd` installs titer with an rc.d script; docs/INSTALL.md "FreeBSD" has the steps.
- `dev` and `mark` choose the routing table (FIB) of a connection. `keep_client_ip` needs titer to run as root.

### OpenBSD

- titer builds and runs on OpenBSD with the system's own interfaces: kqueue, `SO_SPLICE` for the zero-copy relay, pf `divert-to` for transparent, tproxy and quic listeners and for `firewall yes`, and pledge(2) and unveil(2) in place of seccomp and Landlock.
- `gmake install-openbsd` installs titer with an rc.d script; docs/INSTALL.md "OpenBSD" has the steps.
- quic listeners need the small root daemon titer-opener(8), which is installed and not enabled.
- `dev` and `mark` choose the routing table of a connection. `keep_client_ip` needs titer to run as root.

### New

- `pages_host`, `auth_page` and `limit_page`: titer's own pages under a name of the administrator's choice, for a missing proxy login and for a client over its connection limit.
- `udp_port PORT` in a rule with `proto udp` matches the original destination port of a datagram on a quic listener.
- `keepalive IDLE INTERVAL COUNT|off`, with the access-log results `client-gone` and `upstream-gone`. A paused receiver is not cut.
- `firewall_forward deny` drops the forwarded traffic that titer did not take, such as outside DNS and VPNs over UDP; `firewall_bypass` names the traffic that passes untouched.
- `access_log_format squid`, and the request fields `method url status ctype peer code`. The default line is unchanged.
- `proxy_role` names a group of proxy permissions, for file, Redis and Riak sources.
- The list format `adblock` is now called `filter`; the old name still works.
- `titer -V` names the commit and the package version of the build.
- Connection ids keep growing over a binary upgrade.
- The log names the process that sent a SIGTERM or SIGINT.

### Fixed

- An event sink that answers slowly or not at all no longer holds up a stop.
- Riak: answers without a Content-Length are limited in size, a URL with extra path segments is refused, and an IPv6 address gets brackets in the Host header.
- The OpenRC script counts only titer's own binary, run by root or titer's user, as a running titer.
- A name lookup still under way no longer races with titer's exit.
- A start under OpenRC or procd that fails after the firewall was set takes the firewall, policy rules and routes back.
- A denied or refused QUIC flow ends `hello_timeout` after the client's last datagram, not `idle_timeout`.
- Failed upstream sockets and pipes are logged once a second at most per worker, with a count.
- `titer system apply` sets the forwarding sysctl on kernels that kept the trailing newline (IPv6 on Linux 6.12).
- OpenWrt: the journal directory is made before `titer system apply`, and the start waits at most `start_wait` seconds (default 30).
- The service files raise the hard limit of open files to 1048576.

### Packages and documentation

- Ubuntu 24.04 and 26.04: the PPA `ppa:tumanyan/titer` (amd64, arm64, armhf).
- Fedora and EPEL 9 and 10: the COPR project `atumanyan/titer` (x86_64, aarch64).
- OpenWrt: a signed package feed with each release.
- FreeBSD and OpenBSD: source, with an install target for each.
- docs/INSTALL.md has the section "Raspberry Pi and other ARM boards", and docs/BENCHMARKS.md has measurements on two ARM boards.

## 1.0.0

- First public release of titer under the GNU Affero General Public License, version 3 only.
- Debug packages for the deb and the RPM, which are built with the flags of their distribution: `titer-dbgsym` (Debian, Ubuntu), `titer-debuginfo` and `titer-debugsource` (Fedora, the RHEL family); docs/INSTALL.md "Debug packages".
- The packages of a release are built by the workflows of the repository; `SHA256SUMS` is signed with the OpenPGP release key, and every file has a build provenance attestation (docs/DEVELOPER.md "Continuous integration and releases"). `make dist` with `SOURCE_DATE_EPOCH` writes a reproducible tarball.
