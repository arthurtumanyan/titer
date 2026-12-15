# titer on OpenBSD: status

What of the OpenBSD port (docs/INSTALL.md "OpenBSD") was run on a real OpenBSD system, what was only compiled there, and what was not run. The results below were taken on 2026-12-14.

Host: `OpenBSD 8.0 GENERIC.MP#21 amd64`, OpenBSD clang 22.1.6, GNU Make 4.4.1, Python 3.14.9, curl 8.23.0. The section "Verified on the host" ran as an unprivileged user (uid 1000); the section "Verified as root on the host" ran as root through doas.

The tree was copied to the host and built there:

```sh
rsync -a --delete --exclude .git --exclude build ./ HOST:titer-oss/
cd titer-oss && gmake -j4 titer && gmake -j4 test
sh tests/openbsd/smoke.sh "$PWD"
```

## Verified on the host

| Area | Command | Result |
|---|---|---|
| build | `gmake -j4 titer` (the repository's warning flags: `-Wall -Wextra -Wpedantic -Wshadow ...`) | no warning, no error; `titer -V`: `ja4 lists netsrc classifier balance via ratelimit proxyproto account admin events httpproxy socks headers dns` |
| unit tests | `gmake -j4 test` | 31 unit test programs and tests/cli/test_features.sh: 32 suites, 190511 of 190511 checks passed, exit 0 |
| HTTP proxy | tests/openbsd/smoke.sh: `curl -x http://127.0.0.1:13128` to a local `python3 -m http.server` | a small file and 32 MiB byte for byte; ftp(1) with `http_proxy` too |
| `SO_SPLICE` relay | the same script: `curl -p` (CONNECT) and `curl --socks5`, 32 MiB each, then 8 CONNECT tunnels at once | every file byte for byte; `titerctl stats` then shows `"active":0` and every line of the access log ends `ok` |
| byte counters | `curl http://127.0.0.1:19180/metrics` after 11 transfers of 32 MiB | `titer_bytes_total{direction="down"} 369101648` (11 x 33554432 and the small answers), the same in `titerctl stats` and the access log's `down=` |
| SOCKS5 | `curl --socks5` and `--socks5-hostname` (a name resolved by titer) | both answered; the access log names the listener `socks` |
| control socket | `titer ctl -s ~/smoke/ctl.sock stats`, `reload` | answered; the peer's uid and pid come from `SO_PEERCRED` (`struct sockpeercred`) |
| rule files (kqueue `EVFILT_VNODE`) | the rules file replaced by rename(2) with `-> deny`, then written in place with `-> allow`, no reload | 403 within 3 s, then 200 again |
| reload | SIGHUP after a second rules file was added to titer.conf; `titerctl reload` after it was taken out | the added rule denied `localhost` (403), then allowed it again; `titerctl` answered `reloaded` |
| listener change on reload | a `listen` line added, SIGHUP | logged as `listen changed; kept as they are until titerctl upgrade or a restart` (no binary upgrade on OpenBSD) |
| access log rotation | `mv access.log access.log.1`, SIGHUP, one request; then `access_log` moved to a new directory and SIGHUP | a new access.log written, no error; the new directory refused (`under unveil a new directory needs a restart`), the old file kept |
| pledge(2) and unveil(2) | `seccomp yes`, `landlock yes` (the defaults) through all of the above | `seccomp: system calls restricted by pledge("stdio rpath wpath cpath inet dns unix")`, `landlock: file system access restricted to 4 paths (unveil)`; no abort, no core file |
| stop | SIGTERM | exit status 0, control socket and pid file removed; `SIGTERM from a process (the system does not name it): stopping` |
| dns listener on 0.0.0.0 | `listen 0.0.0.0:15353 dns` with `open_proxy yes` and `dns_upstream 127.0.0.1:15354` (a dead local port), A queries from python3 | answered (SERVFAIL, as the upstream is dead) from 127.0.0.1:15353, the address queried |
| install | `gmake install-openbsd DESTDIR=/tmp/stage` | titer, titerctl, the three manual pages, `/etc/rc.d/titer`, `/etc/titer/titer.conf` and `rules.conf`; `ksh -n` accepts both rc.d scripts; `titer -t` of the staged titer.conf stops only at `user _titer does not exist` |

tests/openbsd/smoke.sh: 32 of 32 checks passed.

## Defects found on the host and fixed

| Defect | Fix | Regression check |
|---|---|---|
| The rc.d service never started: rc.d makes /var/run/titer for `_titer`, and the handover of the admin socket to the user (by name, as OpenBSD cannot open a socket's descriptor) was refused in any directory not root's (`cannot hand the admin socket over: users other than root may change the directory`) | the admin socket is bound as the user (seteuid/setegid around bind(2)) where that user may write the directory, so it is the user's from the start and nothing is changed by name; elsewhere it is bound as root and handed over only in a directory of root's, as before (src/admin.c, src/priv.c) | tests/openbsd/root.sh, admin socket checks: 25 of 34 failed with the code before the fix, 34 of 34 pass; the rc.d run above |
| A start failure under rc.d left no trace: rc.subr discards a background daemon's stderr, and an error that stops titer at the start is written there | the rc.d script sets `daemon_logger="daemon.err"` (packaging/openbsd/titer.rc) | the rc.d start failure above |
| A CONNECT or SOCKS5 tunnel stayed open after both ends had closed, until `idle_timeout` or the stop: a splice that ended at the end of stream was made again at once, so the end of stream was never read | pump() reads a direction through the buffer once its splice has ended (src/proxy.c) | smoke.sh: `"active":0` after the transfers, every access log line `ok` |
| Every reload failed with `titer.conf: Permission denied` under unveil: the directory of titer.conf, also that of the access log, the pid file and the control socket, was unveiled once per file, and a second unveil of a path replaces the first (`c` alone was left) | the rules of one path joined before unveil (`landlock_merge`, src/landlock.c) | tests/unit/test_unveil.c; smoke.sh reloads |
| A reload ended titer with SIGABRT: setrlimit(2) of the open-file limit needs the `proc` promise | after pledge a reload leaves the limit as the start set it (src/main.c) | smoke.sh reloads, no core file |
| The access log could not be reopened at a reload or rotation under unveil (the walk from / fails above the unveiled directories) | the access log's directory, reached by the walk at the start, is kept open, and a reopen under unveil opens the file in it with the same rules for links; another directory is refused until a restart (src/log.c) | smoke.sh rotation, and an access log moved to a new directory refused with a message |
| The stop line named `pid 0 (uid 0)`: OpenBSD gives no sender for kill(2) | the line says the system does not name it (src/proxy.c, titer(8)) | smoke.sh log |
| Build: `DST_NONE` is a macro of OpenBSD's `<sys/time.h>`; `struct ucred`, `TCP_KEEPIDLE`, `<sys/random.h>`, Linux's `struct tcp_info` fields; `struct conn` over its bound (OpenBSD's `struct sockaddr_storage` is 256 bytes); `-fstack-clash-protection` unknown to OpenBSD's clang; linker warnings for strcpy(3) | renamed `DST_ABSENT`; `struct sockpeercred`; `SO_KEEPALIVE` alone; `random_bytes`; the relay's keepalive check left out; the bound counts the size of `sockaddr_storage`; OpenBSD's own hardening flags; `str_copy` | the build above |
| Unit tests that assumed Linux (`/proc/self/fd`, `AT_EMPTY_PATH`, CPU affinity, 108-byte `sun_path`, a listen backlog of 0, 127.0.0.2, `upgrade` built, ENETUNREACH for 255.255.255.255) | each made to ask the system, or the Linux-only part left out there | `gmake test` |

## Verified as root on the host

The host's own pf.conf has `set skip on lo`, so a divert-to rule on lo0 is never evaluated there. A test network of pair(4) interfaces is used instead: a client in rdomain 11 (10.99.1.2, fd99:1::2), a server in rdomain 12 (10.99.2.2, fd99:2::2, a python3 server that answers with the address it sees the client at), titer in rdomain 0 between them (10.99.1.1 and 10.99.1.3, fd99:1::1 and fd99:1::3 on pair0; 10.99.2.1, fd99:2::1 on pair2). The pf rules are loaded only into the anchor `titer-test`, hooked into a copy of the running /etc/pf.conf. tests/openbsd/root.sh builds the network, runs the checks and takes it all down again: /etc/pf.conf loaded again, the test's states killed (rdomains 0, 11 and 12), the interfaces destroyed, the anchor flushed until pf removes it. No sysctl is changed (diverted connections end on the host, so no forwarding is needed), and nothing is written to /etc.

```sh
doas groupadd _titer
doas useradd -g _titer -d /var/empty -s /sbin/nologin -c titer _titer
doas sh tests/openbsd/root.sh "$PWD"        # 34 of 34 checks passed
```

The anchor (`pfctl -a titer-test -sr` while root.sh runs):

```
pass in quick on pair0 inet  proto tcp to 10.99.2.2 port 8080 divert-to 127.0.0.1 port 18080
pass in quick on pair0 inet6 proto tcp to fd99:2::2 port 8080 divert-to ::1 port 18080
pass in quick on pair0 inet  proto tcp to 10.99.2.2 port 8081 divert-to 127.0.0.1 port 18081
pass in quick on pair0 inet6 proto tcp to fd99:2::2 port 8081 divert-to ::1 port 18081
pass out quick on pair2 proto tcp from { 10.99.1.2 fd99:1::2 } to port 8081 divert-reply
```

| Area | Command (from tests/openbsd/root.sh) | Result |
|---|---|---|
| start as root, user switch | titer with `listen 0.0.0.0:80 proxy`, `listen 0.0.0.0:53 dns`, `listen [::]:53 dns`, two transparent listeners, `user _titer`, `seccomp yes`, `landlock yes` | `ps -o user=` names `_titer`; `fstat -p` shows `*:80` and `*:53` still open after the switch; the log: `running as user _titer (uid 1001, gid 1001)`, `landlock: file system access restricted to 3 paths (unveil)`, `seccomp: system calls restricted by pledge("stdio rpath wpath cpath inet dns unix")` |
| admin socket after the switch | `admin_socket` and `pid_file` in a directory of `_titer`'s, mode 0750 (as /var/run/titer of rc.d) | the socket is `_titer`'s; `titer ctl ... stats` answers root and `_titer` (`su -s /bin/sh _titer -c ...`); socket and pid file removed by `_titer` at the stop |
| transparent IPv4, divert-to | `route -T11 exec curl http://10.99.2.2:8080/` | answered by the server (`peer=10.99.2.1`, titer's address); the access log names listener `tr4` and `10.99.2.2:8080`, the original destination from getsockname(2) |
| transparent IPv6, divert-to | `route -T11 exec curl 'http://[fd99:2::2]:8080/'` | answered (`peer=fd99:2::1`); access log: `tr6`, `[fd99:2::2]:8080` |
| proxy on port 80 after the switch | `route -T11 exec curl -x http://10.99.1.1:80 http://10.99.2.2:8080/` | answered |
| dns on 0.0.0.0 and [::] | queries from a connected UDP socket (which drops an answer from any other address) to 10.99.1.1, 10.99.1.3 (second address of pair0, not the one the route picks as the source), fd99:1::1, fd99:1::3 and 127.0.0.1; `dns_upstream` a dead local port | each answered (SERVFAIL, id kept) from the address queried: `IP_RECVDSTADDR`/`IP_SENDSRCADDR` and `IPV6_RECVPKTINFO`/`IPV6_PKTINFO` work. With `net.inet.ip.forwarding=0` OpenBSD takes a packet only for an address of the interface it came in on, so a query to pair2's 10.99.2.1 from the client is dropped by the kernel, with or without titer |
| reload as `_titer` under pledge and unveil | SIGHUP, then the transparent request again | alive, answered; stop with status 0, no core file |
| keep_client_ip, SO_BINDANY | titer as root (no `user`): `listen 127.0.0.1:18081 tproxy keep_client_ip` and `[::1]:18081`, pledge and unveil on; `route -T11 exec curl http://10.99.2.2:8081/` and `http://[fd99:2::2]:8081/` | the server sees the client: `peer=10.99.1.2` and `peer=fd99:1::2`; the answers come back through `divert-reply`; pledge allows SO_BINDANY (no abort) |
| keep_client_ip with user | the same with `user _titer` | refused: `keep_client_ip binds to the client's address (SO_BINDANY), which only root may do here` |
| install into DESTDIR | `doas gmake install-openbsd DESTDIR=/tmp/stage-root` | etc/rc.d/titer (0555), etc/titer/titer.conf and rules.conf, usr/local/sbin/titer and the titerctl link, the three manual pages; `titer -t -c /tmp/stage-root/etc/titer/titer.conf`: valid, 2 listeners, 1 rule |
| rc.d | `doas gmake install-openbsd`, `rcctl enable titer`, `rcctl start titer`, `rcctl check titer`, `titerctl stats` (root and `_titer`), `rcctl reload titer`, `rcctl stop titer` | `titer(ok)` at start, check and reload, `titer(failed)` after the stop; runs as `_titer`; /var/run/titer holds `titer.sock` (`srw------- _titer _titer`) and `titer.pid`, both removed at the stop; syslog: started, the access log in JSON, `configuration and rules reloaded (SIGHUP)`, `stopped` |
| rc.d start failure | port 3910 taken by another program, `rcctl start titer` | `titer(failed)`; syslog (daemon.err): `titer: listen 127.0.0.1:3910: bind: Address already in use` |

The rc.d service was removed again afterwards: `rcctl disable titer`, the installed files (/etc/rc.d/titer, /etc/titer, /usr/local/sbin/titer and titerctl, the manual pages, /var/run/titer) deleted, `userdel _titer`. After the last run `pfctl -sr` and /etc/pf.conf were identical to the copies taken before the first one, `pfctl -sA` listed no anchor, and no pair interface was left. The empty routing tables 11 and 12 stay in the kernel until the next boot. No sysctl was changed.

## Compiled only, or not run on OpenBSD

- packaging/openbsd/port, `make package`: NOT RUN. The host has no ports tree (/usr/ports does not exist), and the port needs bsd.port.mk; packaging/openbsd/README.md lists what it still needs.
- A titer that fails after it has written `pid_file` leaves the file behind (as on Linux); the next start overwrites it, and `rcctl check` looks for the process, not the file.

- `test_config` and `test_rules` are built only with every feature (`upgrade`, `quic`, `firewall` and the rule words `dev`, `mark` included), so not on OpenBSD. Built and run there by hand (`gmake build/test/test_config build/test/test_rules`), 452 of 500 and 2584 of 2605 checks passed; every failure was one of those Linux-only words or features, the 104-byte `sun_path`, or `SO_KEEPALIVE` read back as 8.
- `test_seccomp`, `test_landlock`, `test_dns_thread` (`pthread_timedjoin_np`), `test_priv` (capabilities) and `test_util` (`CLONE_NEWUSER`) test Linux interfaces and are not built.
- tests/cli/test_cli.sh needs the full build and is skipped by `gmake test`. Run by hand (`bash tests/cli/test_cli.sh ./titer`): 102 of 130; the failures are the Linux-only `titer system`, the examples that use `mark`, `dev` or a quic listener, the `/proc` reads of the open-file limit checks, a port the script found busy, and GNU `head -c`. The pid file and the SIGTERM exit status, which failed there on that busy port, pass when run by hand.
- The TCP keepalive times (`keepalive IDLE INTERVAL COUNT`) are not set per socket on OpenBSD (titer.conf(5) keepalive); only `SO_KEEPALIVE` is.
