# 16. Upgrades and reloads without drops

<!-- handbook: part IV, kind task -->

This chapter covers binary upgrades, reloads, drain.

## What it does and when to use it

Three operations change a running titer, none of which refuses a new connection or cuts an open one:

| Operation | What changes | Commands | When |
|---|---|---|---|
| reload | titer.conf (the settings a reload applies) and every rule source; the process stays | `systemctl reload titer`, `titerctl reload`, SIGHUP | a changed rule or setting (chapter 13 in detail) |
| binary upgrade | everything: a new process from the binary at titer's path, with every setting of titer.conf, the sockets handed over | `titerctl upgrade`, SIGUSR2, `systemctl kill --kill-whom=main -s SIGUSR2 titer` (systemd 257; RHEL 8's systemd 239 spells it `--kill-who=main`: both run by tests/integ/test_units_systemd.py); the packages do it after installing | a new version, or settings a reload keeps (`listen`, `workers`, `user`, `events` ...) |
| drain | titer stops accepting and ends when its open connections have ended (or at a deadline) | `titerctl drain [DURATION]`, the old process of an upgrade | maintenance of a machine (with the unit's restart held off, below); a pod's `preStop`; the end of an upgrade |

A reload by the service (`systemctl reload titer`, `rc-service titer reload`) also applies the firewall directives of titer.conf (`titer system apply` runs before `titerctl reload`); `titerctl reload` and SIGHUP alone do not. A binary upgrade and a package upgrade leave the firewall and the journal as they are: the package scripts take the system changes back only when the package is removed, not when it is replaced by a newer version.

A restart (`systemctl restart titer`) is none of these: it closes the listeners and every connection, and a new connection is refused until the new process listens (socket activation, below, keeps them waiting instead).

**What a binary upgrade keeps and what it does not.** titer starts the binary at the path it was started from, with the same arguments, and hands it every listening socket, the admin sockets, the access log and its connection to systemd. The new process reads titer.conf and the rules; once its workers run, the old one stops accepting and exits with status 0 when its last connection has ended (or at `drain_timeout`). Both accept on the same sockets in between. A listener that stays keeps its sockets, one that is gone closes with the old process, a new one is opened by the new process. What the old process had in memory starts empty in the new one: the counters of `/metrics` and `/stats` (Prometheus' `rate()` and `increase()` take that as a counter reset), the accounting tables, rules and list entries added with `titerctl rules add` and `list add`, upstream health (checked again at once), rate-limit buckets. The connection ids are not in that list either: the new process numbers its connections from 2^24 above the last id the old one gave, so that the ids of `titerctl conns`, `titerctl kill` and the access log's `conn` keep growing across the upgrade and those of the two processes stay apart while the old one drains (more than 2^24 new connections in the old process after the handover give a warning, as ids may then repeat).

**The sandbox stays.** On OpenBSD and FreeBSD the new process is started by titer-supervise and sets up its own pledge(2) and unveil(2) or capability mode, as at a start. On FreeBSD titer-supervise itself runs in capability mode; a small launcher, made by it before and outside capability mode, starts the binary at the path of the package each time, so the new file after `pkg upgrade`. On Linux the system call filter (`seccomp`) and the Landlock rules of the old process hold for every process it starts, the new one included, and cannot be lifted; the new process adds its own only where they are stricter ([15](15-service.md)). A directory that the old process had no rule for stays out of reach after the upgrade too: a `list` line added since the start that names a directory outside those of the start needs a restart, except below `/var/lib/titer/lists` (`/var/titer/lists` on OpenBSD), which is read beneath from the start when it is there ([12](12-host-lists.md)). A filter in mode `yes` that is not the one the new binary makes (another version or build, which makes other system calls) would end the new process at the first call it does not allow, so the new process ends before it serves (`seccomp: the system call filter of the titer before the binary upgrade is not this binary's`), the old one goes on, and a restart starts the new binary; the upgrade scripts of the packages report that the new binary did not take over.

**A new process that cannot run changes nothing**: the old one logs the reason and goes on with its pid file and its admin socket (an error in the new titer.conf, a binary that is not there, a start longer than `upgrade_timeout`).

## Diagram

![titerctl upgrade or SIGUSR2 makes the old titer start the binary at its path with the same arguments and hand it every listening socket, the admin sockets, the access log and the systemd connection; the new titer reads titer.conf and the rules, starts its workers and tells the old one; both accept on the same sockets until the old one stops accepting, finishes its open connections within drain_timeout and exits; a new process that fails changes nothing](../img/upgrade-handover.svg)

## What is needed

- The build feature upgrade (in the default build and every package; `titer -V`), a `pid_file` and an `admin_socket` (in the packaged titer.conf) for `titerctl` and the service manager to follow the new process.
- The new binary at the same path as the old one (a package upgrade puts it there); under `user`, the new process starts as that user: the files it reads must be readable by it, and a new listener on a port below 1024 needs CAP_NET_BIND_SERVICE, which only a start as root (with `user`) or the unit's `AmbientCapabilities=` gives.
- For socket activation: the packaged `titer.socket` (systemd).

## Files

On the titer machine, as root: an HTTP proxy with the control socket, the pid file, and the two bounds of an upgrade:

```sh lab router os=linux
mkdir -p /etc/titer /run/titer /var/log/titer
cat > /etc/titer/titer.conf <<'EOF'
listen 192.168.1.1:3910 proxy name=lan
rules rules.conf
access_log /var/log/titer/access.log
pid_file /run/titer/titer.pid
admin_socket /run/titer/titer.sock
# a new binary gets 2 minutes to start; an old process stays at most 30 minutes for its connections
upgrade_timeout 2m
drain_timeout 30m
EOF
echo '* -> allow' > /etc/titer/rules.conf
titer -t -c /etc/titer/titer.conf | grep valid
systemctl restart titer
```
```
titer: configuration /etc/titer/titer.conf is valid: 1 listener(s), 1 rule(s) from 1 file(s)
```

On OpenBSD the same, in /var/run, and started by rcctl(8): the rc.d script runs titer under titer-supervise, through which the upgrade is made (titer.conf(5) upgrade):

```sh lab router os=openbsd
mkdir -p /etc/titer /var/run/titer /var/log/titer
cat > /etc/titer/titer.conf <<'EOF'
listen 192.168.1.1:3910 proxy name=lan
rules rules.conf
access_log /var/log/titer/access.log
pid_file /var/run/titer/titer.pid
admin_socket /var/run/titer/titer.sock
# a new binary gets 2 minutes to start; an old process stays at most 30 minutes for its connections
upgrade_timeout 2m
drain_timeout 30m
EOF
echo '* -> allow' > /etc/titer/rules.conf
titer -t -c /etc/titer/titer.conf | grep valid
rcctl restart titer
```
```
titer: configuration /etc/titer/titer.conf is valid: 1 listener(s), 1 rule(s) from 1 file(s)
```

On FreeBSD the same, in /var/run and the package's directory /usr/local/etc/titer, and started by service(8): the rc.d script runs titer under titer-supervise, through which the upgrade is made (titer.conf(5) upgrade):

```sh lab router os=freebsd
mkdir -p /usr/local/etc/titer /var/run/titer /var/log/titer
cat > /usr/local/etc/titer/titer.conf <<'EOF'
listen 192.168.1.1:3910 proxy name=lan
rules rules.conf
access_log /var/log/titer/access.log
pid_file /var/run/titer/titer.pid
admin_socket /var/run/titer/titer.sock
# a new binary gets 2 minutes to start; an old process stays at most 30 minutes for its connections
upgrade_timeout 2m
drain_timeout 30m
EOF
echo '* -> allow' > /usr/local/etc/titer/rules.conf
titer -t -c /usr/local/etc/titer/titer.conf | grep valid
service titer restart
```
```
titer: configuration /usr/local/etc/titer/titer.conf is valid: 1 listener(s), 1 rule(s) from 1 file(s)
```

| Value | Meaning | Here |
|---|---|---|
| `pid_file` | titer's pid; the new process of an upgrade writes its own, so the service manager and scripts follow it | /run/titer/titer.pid |
| `admin_socket` | titerctl's socket; it moves to the new process with the upgrade | /run/titer/titer.sock |
| `upgrade_timeout 2m` | how long a new process may take until its workers run (default 60 s); large rule sets or slow network sources need more | 2 minutes |
| `drain_timeout 30m` | how long an old process (and `titerctl drain` without a duration) waits for its open connections; the rest are closed, logged as `drained` (default 30 s; 0: as long as they last, the old process staying with every thread and timer) | 30 minutes |

**Socket activation** (systemd): with `titer.socket`, systemd holds the listening sockets, so connections that arrive during a restart wait in the socket's queue instead of being refused. Each `ListenStream=` names the address of a `listen` directive; titer takes the sockets by address and opens the others itself:

| titer.conf | titer.socket |
|---|---|
| `listen *:3910 proxy` | `ListenStream=3910` with `BindIPv6Only=both` |
| `listen 0.0.0.0:443 reverse` | `ListenStream=0.0.0.0:443` |
| `listen [::]:443 reverse` | `ListenStream=[::]:443` with `BindIPv6Only=ipv6-only` |
| `listen 0.0.0.0:9443 tproxy` | `ListenStream=0.0.0.0:9443` with `Transparent=yes` |

```
systemctl enable --now titer.socket titer.service
```

The workers then share one socket from systemd (instead of one `SO_REUSEPORT` socket each), whose backlog is the socket unit's `Backlog=`. A socket that matches no `listen`, or differs from it, stops the start with the reason (`titer: socket 0.0.0.0:9443 from systemd: a tproxy listener needs a transparent socket (Transparent=yes)`); dns and quic listeners open their own sockets always. tests/integ/test_systemd.py runs the shipped units with systemd, tests/integ/test_hardening.py the socket handover with the test in systemd's role.

### Updating the package by hand

Each system takes a new release with its own package manager; a package upgrade on Linux hands the running titer the new binary without dropping connections (the section above); on FreeBSD `pkg upgrade` does the same: the package's post-install script runs `service titer upgrade` for each titer of the rc(8) script that runs, which waits up to 30 s for the new titer to write its pid file and says whether it took over (`titer: the new titer (pid N) serves`; otherwise the titer before goes on and `service titer restart` starts the new binary). The package has no file in `/usr/local/etc/titer`, which titer's user owns: its examples are in `/usr/local/share/examples/titer` and its samples and the blocklists' sources in `/usr/local/share/titer`, so no upgrade writes or removes anything there as root; the first upgrade from a package of the former layout holds the directory as root's while pkg(8) removes that package's files from it, and is refused when `examples` or `blocklists` there is a link, or a directory other than root's own while that package has files below it. The steps of titer's user in the rc(8) script and the package scripts run through `titer system run-as`, away from the administrator's terminal and environment (docs/INSTALL.md, FreeBSD). On OpenBSD `pkg_add -u` does the same: the last line of the package's packing list runs `/etc/rc.d/titer upgrade` (an action of the script, not of rcctl(8)) for each rc.d script of titer, with the same 30 s wait and the same messages (`rcctl restart titer` starts the new binary when it did not take over); after a package made before 18 December 2026, `titerctl upgrade` does it by hand. On FreeBSD `pkg upgrade` of titer-monitoring keeps Prometheus and Grafana as they were, as Linux's try-restart: a running service runs again with the new files (its daemon(8) starts the program again, or cron(8) where the package before stopped it), a stopped one stays stopped (docs/INSTALL.md, titer-monitoring on FreeBSD). Both go through titer-supervise, which starts the new binary there, since titer under pledge(2) or in capability mode starts no program. The configuration in /etc/titer is kept by every package manager (changed files are not replaced), and a copy made first serves for the undo:

```sh
tar czf /var/backups/titer-etc-$(date +%Y%m%d-%H%M%S).tgz -C / etc/titer
```

| System | From | Command |
|---|---|---|
| Debian, Ubuntu | files of the release | `apt install ./titer_VERSION_ARCH.deb` (and `./titer-doc_VERSION_all.deb`) |
| Fedora, RHEL | files of the release | `dnf upgrade ./titer-VERSION-1.fcN.ARCH.rpm` |
| Fedora, RHEL | COPR | `dnf upgrade --refresh titer` |
| Alpine | files of the release | `apk add --allow-untrusted ./titer-VERSION-r0.ARCH.apk ./titer-openrc-VERSION-r0.ARCH.apk` |
| OpenWrt 24.10 | the feed (docs/INSTALL.md "OpenWrt") | `opkg update && opkg upgrade titer` |
| OpenWrt 25.12 | the feed | `apk update && apk upgrade titer` |

The files of a release are checked before the upgrade (docs/INSTALL.md "Getting the packages": the signature of `SHA256SUMS`, then `sha256sum -c --ignore-missing SHA256SUMS`).

After the upgrade, on every system, the build line shows the new release revision, the same text whatever the package format (titer(8) `-V`):

```
$ titer -V | grep build
build: 1.0.0-56, commit 0e020f6a
```

`titerctl status` has the same line, and `titer_build_info{revision="56"}` changes in Prometheus. The service is checked with `systemctl is-active titer`, `rc-service titer status` (Alpine) or `/etc/init.d/titer status` (OpenWrt).

## Client side

Clients notice nothing: a new connection is accepted by the old or the new process, an open one goes on in the old process until it ends. Long connections (tunnels, WebSockets, streamed answers, SSH through a SOCKS5 listener) keep the old process alive up to `drain_timeout`; at that deadline they are closed, and the client sees its connection end as when a server goes away.

## Checks

**A binary upgrade with a transfer under way.** From a client, a large download (32 MB, at most 8 MB/s) in the background:

```sh lab client os=linux
rm -f /tmp/big.out
( curl -s -o /dev/null --limit-rate 8M -w '%{http_code} %{size_download}\n' \
    -x http://192.168.1.1:3910 http://www.example.com/big > /tmp/big.out 2> /dev/null < /dev/null & )
for i in $(seq 50); do ss -Htn state established dst 192.168.1.1:3910 | grep -q . && break; sleep 0.1; done
ss -Htn state established dst 192.168.1.1:3910 | wc -l
```
```
1
```

On OpenBSD and FreeBSD, netstat(1) in place of ss(8), and wc(1) pads its count to eight places:

```sh lab client os=openbsd,freebsd
rm -f /tmp/big.out
( curl -s -o /dev/null --limit-rate 8M -w '%{http_code} %{size_download}\n' \
    -x http://192.168.1.1:3910 http://www.example.com/big > /tmp/big.out 2> /dev/null < /dev/null & )
for i in $(seq 50); do netstat -n -p tcp | awk '$5 == "192.168.1.1.3910" && $6 == "ESTABLISHED"' | grep -q . && break; sleep 0.1; done
netstat -n -p tcp | awk '$5 == "192.168.1.1.3910" && $6 == "ESTABLISHED"' | wc -l
```
```
       1
```

On the titer machine, meanwhile, the upgrade (the same binary here; a package puts the new one in place first): the pid file names the new process once it serves, and the old one drains:

```sh lab router os=linux
old=$(cat /run/titer/titer.pid); echo "$old" > /run/titer/old.pid
titerctl upgrade
for i in $(seq 100); do [ "$(cat /run/titer/titer.pid)" != "$old" ] && break; sleep 0.05; done
[ "$(cat /run/titer/titer.pid)" != "$old" ] && echo "new process"
kill -0 "$old" && echo "the old one drains"
journalctl -u titer | grep -o 'upgrade: the new titer (pid [0-9]*) serves; this one hands over and drains' | sed 's/pid [0-9]*/pid N/'
```
```
upgrade started; the log has the outcome
new process
the old one drains
upgrade: the new titer (pid N) serves; this one hands over and drains
```

On OpenBSD the upgrade is made through titer-supervise, the daemon of the rc.d script (`/etc/rc.d/titer upgrade` asks the same of it), and titer's messages are in syslog:

```sh lab router os=openbsd
old=$(cat /var/run/titer/titer.pid); echo "$old" > /var/run/titer/old.pid
titerctl upgrade
for i in $(seq 100); do [ "$(cat /var/run/titer/titer.pid)" != "$old" ] && break; sleep 0.05; done
[ "$(cat /var/run/titer/titer.pid)" != "$old" ] && echo "new process"
kill -0 "$old" && echo "the old one drains"
grep -o 'upgrade: the new titer (pid [0-9]*) serves; this one hands over and drains' /var/log/daemon | sed 's/pid [0-9]*/pid N/'
```
```
upgrade started; the log has the outcome
new process
the old one drains
upgrade: the new titer (pid N) serves; this one hands over and drains
```

On FreeBSD the upgrade is made through titer-supervise, the daemon of the rc.d script (`service titer upgrade` asks the same of it), and titer's messages are in syslog (/var/log/messages):

```sh lab router os=freebsd
old=$(cat /var/run/titer/titer.pid); echo "$old" > /var/run/titer/old.pid
titerctl upgrade
for i in $(seq 100); do [ "$(cat /var/run/titer/titer.pid)" != "$old" ] && break; sleep 0.05; done
[ "$(cat /var/run/titer/titer.pid)" != "$old" ] && echo "new process"
kill -0 "$old" && echo "the old one drains"
grep -o 'upgrade: the new titer (pid [0-9]*) serves; this one hands over and drains' /var/log/messages | sed 's/pid [0-9]*/pid N/'
```
```
upgrade started; the log has the outcome
new process
the old one drains
upgrade: the new titer (pid N) serves; this one hands over and drains
```

From the client: a new connection is served by the new process, and the download that began before ends whole; then the old process exits:

```sh lab client
curl -s -o /dev/null -w 'new: %{http_code}\n' -x http://192.168.1.1:3910 http://www.example.com/
for i in $(seq 100); do [ -s /tmp/big.out ] && break; sleep 0.1; done
echo "open before the upgrade: $(cat /tmp/big.out)"
```
```
new: 200
open before the upgrade: 200 32000000
```

```sh lab router os=linux
old=$(cat /run/titer/old.pid)
for i in $(seq 100); do kill -0 "$old" 2>/dev/null || break; sleep 0.05; done
kill -0 "$old" 2>/dev/null || echo "the old process has ended"
grep -c 'www.example.com http rule=1 ok' /var/log/titer/access.log
```
```
the old process has ended
2
```

On OpenBSD and FreeBSD, with the paths of /var/run:

```sh lab router os=openbsd,freebsd
old=$(cat /var/run/titer/old.pid)
for i in $(seq 100); do kill -0 "$old" 2>/dev/null || break; sleep 0.05; done
kill -0 "$old" 2>/dev/null || echo "the old process has ended"
grep -c 'www.example.com http rule=1 ok' /var/log/titer/access.log
```
```
the old process has ended
2
```

Both connections are in the one access log: the file was handed to the new process too.

**A setting only a new process applies.** A reload names it and keeps the old value; the upgrade applies it:

```sh lab router os=linux
cat > /etc/titer/titer.conf <<'EOF'
listen 192.168.1.1:3910 proxy name=lan
listen 192.168.1.1:3911 proxy name=lan2
rules rules.conf
access_log /var/log/titer/access.log
pid_file /run/titer/titer.pid
admin_socket /run/titer/titer.sock
upgrade_timeout 2m
drain_timeout 30m
EOF
titerctl reload
titerctl upgrade > /dev/null
for i in $(seq 100); do ss -Hltn src 192.168.1.1:3911 | grep -q . && break; sleep 0.05; done
ss -Hltn src 192.168.1.1:3911 | grep -q . && echo "listening on 3911"
```
```
reloaded; changed but kept until titerctl upgrade: listen
listening on 3911
```

On OpenBSD, with the paths of /var/run and netstat(1) in place of ss(8):

```sh lab router os=openbsd
cat > /etc/titer/titer.conf <<'EOF'
listen 192.168.1.1:3910 proxy name=lan
listen 192.168.1.1:3911 proxy name=lan2
rules rules.conf
access_log /var/log/titer/access.log
pid_file /var/run/titer/titer.pid
admin_socket /var/run/titer/titer.sock
upgrade_timeout 2m
drain_timeout 30m
EOF
titerctl reload
titerctl upgrade > /dev/null
for i in $(seq 100); do netstat -an -p tcp | awk '$4 == "192.168.1.1.3911" && $6 == "LISTEN"' | grep -q . && break; sleep 0.05; done
netstat -an -p tcp | awk '$4 == "192.168.1.1.3911" && $6 == "LISTEN"' | grep -q . && echo "listening on 3911"
```
```
reloaded; changed but kept until titerctl upgrade: listen
listening on 3911
```

On FreeBSD, with the paths of /var/run and of the package, and netstat(1) in place of ss(8):

```sh lab router os=freebsd
cat > /usr/local/etc/titer/titer.conf <<'EOF'
listen 192.168.1.1:3910 proxy name=lan
listen 192.168.1.1:3911 proxy name=lan2
rules rules.conf
access_log /var/log/titer/access.log
pid_file /var/run/titer/titer.pid
admin_socket /var/run/titer/titer.sock
upgrade_timeout 2m
drain_timeout 30m
EOF
titerctl reload
titerctl upgrade > /dev/null
for i in $(seq 100); do netstat -an -p tcp | awk '$4 == "192.168.1.1.3911" && $6 == "LISTEN"' | grep -q . && break; sleep 0.05; done
netstat -an -p tcp | awk '$4 == "192.168.1.1.3911" && $6 == "LISTEN"' | grep -q . && echo "listening on 3911"
```
```
reloaded; changed but kept until titerctl upgrade: listen
listening on 3911
```

```sh lab client
curl -s -o /dev/null -w '3911: %{http_code}\n' -x http://192.168.1.1:3911 http://www.example.com/
```
```
3911: 200
```

**A new process that fails changes nothing.** A titer.conf with an error: the new process refuses it, the old one says why and goes on serving with its pid file and socket:

```sh lab router os=linux
cp /etc/titer/titer.conf /etc/titer/titer.conf.good
echo 'workers many' >> /etc/titer/titer.conf
pid=$(cat /run/titer/titer.pid)
titerctl upgrade > /dev/null
for i in $(seq 100); do journalctl -u titer | grep -q 'the new titer exited with status 1' && break; sleep 0.05; done
mv /etc/titer/titer.conf.good /etc/titer/titer.conf
journalctl -u titer | grep -o 'titer: .*workers: .*\|upgrade: the new titer exited with status 1 (its messages are above).*' | sed 's|^titer: .*titer.conf:|titer.conf:|'
[ "$(cat /run/titer/titer.pid)" = "$pid" ] && titerctl stats 0 | grep -o '"rules":1'
```
```
titer.conf:9: workers: expected auto or 1-1024
upgrade: the new titer exited with status 1 (its messages are above); this titer goes on
"rules":1
```

On OpenBSD, with the paths of /var/run, titer's messages in syslog and the alternatives of grep(1) as an extended expression:

```sh lab router os=openbsd
cp /etc/titer/titer.conf /etc/titer/titer.conf.good
echo 'workers many' >> /etc/titer/titer.conf
pid=$(cat /var/run/titer/titer.pid)
titerctl upgrade > /dev/null
for i in $(seq 100); do grep -q 'the new titer exited with status 1' /var/log/daemon && break; sleep 0.05; done
mv /etc/titer/titer.conf.good /etc/titer/titer.conf
grep -oE 'titer: .*workers: .*|upgrade: the new titer exited with status 1 \(its messages are above\).*' /var/log/daemon | sed 's|^titer: .*titer.conf:|titer.conf:|'
[ "$(cat /var/run/titer/titer.pid)" = "$pid" ] && titerctl stats 0 | grep -o '"rules":1'
```
```
titer.conf:9: workers: expected auto or 1-1024
upgrade: the new titer exited with status 1 (its messages are above); this titer goes on
"rules":1
```

On FreeBSD, with the paths of /var/run and of the package, titer's messages in syslog and the alternatives of grep(1) as an extended expression:

```sh lab router os=freebsd
cp /usr/local/etc/titer/titer.conf /usr/local/etc/titer/titer.conf.good
echo 'workers many' >> /usr/local/etc/titer/titer.conf
pid=$(cat /var/run/titer/titer.pid)
titerctl upgrade > /dev/null
for i in $(seq 100); do grep -q 'the new titer exited with status 1' /var/log/messages && break; sleep 0.05; done
mv /usr/local/etc/titer/titer.conf.good /usr/local/etc/titer/titer.conf
grep -oE 'titer: .*workers: .*|upgrade: the new titer exited with status 1 \(its messages are above\).*' /var/log/messages | sed 's|^titer: .*titer.conf:|titer.conf:|'
[ "$(cat /var/run/titer/titer.pid)" = "$pid" ] && titerctl stats 0 | grep -o '"rules":1'
```
```
titer.conf:9: workers: expected auto or 1-1024
upgrade: the new titer exited with status 1 (its messages are above); this titer goes on
"rules":1
```

**Drain.** `titerctl drain` closes the listening sockets at once (a new connection is refused, so a load balancer or a client's second address takes over), finishes the open connections and ends titer with status 0; with a duration, the connections still open then are closed and logged as `drained`. From a client, a download that is still running, and a new connection after the drain began:

```sh lab client os=linux
rm -f /tmp/big.out
( curl -s -o /dev/null --limit-rate 8M -w '%{http_code} %{size_download}\n' \
    -x http://192.168.1.1:3910 http://www.example.com/big > /tmp/big.out 2> /dev/null < /dev/null & )
for i in $(seq 50); do ss -Htn state established dst 192.168.1.1:3910 | grep -q . && break; sleep 0.1; done
ss -Htn state established dst 192.168.1.1:3910 | wc -l
```
```
1
```

On OpenBSD and FreeBSD, netstat(1) in place of ss(8), and wc(1) pads its count to eight places:

```sh lab client os=openbsd,freebsd
rm -f /tmp/big.out
( curl -s -o /dev/null --limit-rate 8M -w '%{http_code} %{size_download}\n' \
    -x http://192.168.1.1:3910 http://www.example.com/big > /tmp/big.out 2> /dev/null < /dev/null & )
for i in $(seq 50); do netstat -n -p tcp | awk '$5 == "192.168.1.1.3910" && $6 == "ESTABLISHED"' | grep -q . && break; sleep 0.1; done
netstat -n -p tcp | awk '$5 == "192.168.1.1.3910" && $6 == "ESTABLISHED"' | wc -l
```
```
       1
```

```sh lab router os=linux
p=$(cat /run/titer/titer.pid); echo "$p" > /run/titer/old.pid
titerctl drain 1s
for i in $(seq 100); do ss -Hltn src 192.168.1.1:3910 | grep -q . || break; sleep 0.05; done
ss -Hltn src 192.168.1.1:3910 | grep -q . || echo "port 3910 closed"
```
```
draining
port 3910 closed
```

On OpenBSD and FreeBSD, with the paths of /var/run and netstat(1) in place of ss(8):

```sh lab router os=openbsd,freebsd
p=$(cat /var/run/titer/titer.pid); echo "$p" > /var/run/titer/old.pid
titerctl drain 1s
for i in $(seq 100); do netstat -an -p tcp | awk '$4 == "192.168.1.1.3910" && $6 == "LISTEN"' | grep -q . || break; sleep 0.05; done
netstat -an -p tcp | awk '$4 == "192.168.1.1.3910" && $6 == "LISTEN"' | grep -q . || echo "port 3910 closed"
```
```
draining
port 3910 closed
```

```sh lab client
curl -s -o /dev/null -w 'new: %{http_code}\n' -x http://192.168.1.1:3910 http://www.example.com/ || true
for i in $(seq 100); do [ -s /tmp/big.out ] && break; sleep 0.1; done
read code size < /tmp/big.out
[ "$size" -lt 32000000 ] && echo "open during the drain: $code, cut short at the deadline"
```
```
new: 000
open during the drain: 200, cut short at the deadline
```

The download had 1 s left: titer closed it at the deadline (about 8 MB of 32 sent at 8 MB/s; the number varies with the timing), and wrote its line before it exited:

```sh lab router os=linux
old=$(cat /run/titer/old.pid)
for i in $(seq 100); do kill -0 "$old" 2>/dev/null || break; sleep 0.05; done
kill -0 "$old" 2>/dev/null || echo "titer has ended"
grep -o 'www.example.com http rule=1 drained' /var/log/titer/access.log
journalctl -u titer | grep -o 'draining: .*\|titer.info.: stopped' | tail -2
```
```
titer has ended
www.example.com http rule=1 drained
draining: no new connections; titer exits when the open ones have ended or at the deadline
titer[info]: stopped
```

On OpenBSD, titer's messages are in syslog (/var/log/daemon: the rc.d script sends titer's standard error there), and grep(1) takes the alternatives as an extended expression:

```sh lab router os=openbsd
old=$(cat /var/run/titer/old.pid)
for i in $(seq 100); do kill -0 "$old" 2>/dev/null || break; sleep 0.05; done
kill -0 "$old" 2>/dev/null || echo "titer has ended"
grep -o 'www.example.com http rule=1 drained' /var/log/titer/access.log
grep -oE 'draining: .*|titer.info.: stopped' /var/log/daemon | tail -2
```
```
titer has ended
www.example.com http rule=1 drained
draining: no new connections; titer exits when the open ones have ended or at the deadline
titer[info]: stopped
```

On FreeBSD, titer's messages are in syslog (/var/log/messages: the rc.d script sends titer's standard error there), and grep(1) takes the alternatives as an extended expression:

```sh lab router os=freebsd
old=$(cat /var/run/titer/old.pid)
for i in $(seq 100); do kill -0 "$old" 2>/dev/null || break; sleep 0.05; done
kill -0 "$old" 2>/dev/null || echo "titer has ended"
grep -o 'www.example.com http rule=1 drained' /var/log/titer/access.log
grep -oE 'draining: .*|titer.info.: stopped' /var/log/messages | tail -2
```
```
titer has ended
www.example.com http rule=1 drained
draining: no new connections; titer exits when the open ones have ended or at the deadline
titer[info]: stopped
```

With systemd, `Restart=always` starts titer again after a drain (exit status 0 counts as an end that the unit restarts): one second after the drain ended titer listens again. That suits the end of an upgrade; with socket activation, connections that arrive meanwhile wait in systemd's socket and are served by the new process.

**A drain for maintenance** keeps titer down afterwards: a runtime drop-in (gone at the next boot) turns the restart off before the drain and is removed when the machine is back (`systemctl revert` would remove the drop-ins in /etc as well); systemd applies the changed `Restart=` to the running service at `daemon-reload` (run under systemd 257 by tests/integ/test_units_systemd.py: titer stays down after the drain and starts again afterwards):

```sh
mkdir -p /run/systemd/system/titer.service.d
printf '[Service]\nRestart=no\n' > /run/systemd/system/titer.service.d/maintenance.conf
systemctl daemon-reload
titerctl drain 10m
# ... once titer has ended (systemctl is-active titer: inactive), the maintenance; afterwards:
rm /run/systemd/system/titer.service.d/maintenance.conf
systemctl daemon-reload
systemctl start titer
```

`systemctl stop titer` instead of a drain ends titer at once, its open connections with it.

## Logs and Grafana

An upgrade, its failure and a drain in titer's log:

```
titer[info]: upgrade: starting /usr/sbin/titer (pid 4242)
titer[info]: listen 0.0.0.0:443: 4 socket(s) from the previous titer
titer[info]: started 4 worker(s), 2 listener(s)
titer[info]: upgrade: the new titer (pid 4242) serves; this one hands over and drains
titer[info]: draining: no new connections; titer exits when the open ones have ended or at the deadline
titer[info]: stopped
titer[error]: upgrade: the new titer exited with status 1 (its messages are above); this titer goes on
titer[error]: upgrade: cannot start /usr/sbin/titer: No such file or directory; this titer goes on
titer[error]: upgrade: the new titer was not ready within 60000 ms and was stopped; this titer goes on
```

| Metric | Shows |
|---|---|
| `titer_uptime_seconds` | starts at 0 in the new process: `resets(titer_uptime_seconds[1h])` counts upgrades and restarts |
| `titer_build_info{version,commit,package,revision}` | the version, commit, package and revision of the process that answers the scrape: the new ones after an upgrade, also when only the package revision changed |
| `titer_connections_active` | of the process that answers: the old one's connections are not in it while it drains |
| `titer_connections_ended_total{result="drained"}` | connections closed at a drain's deadline |

The Grafana dashboard shows the version and the uptime in its first row; a fleet's upgrade shows as the version changing per instance.

**A package upgrade** hands over the same way: the package's scripts install the new binary and send SIGUSR2 to every running titer and titer@NAME (no restart). With systemd they wait up to 20 s for the new process to take over (the unit's main pid changes); when it refuses (titer.conf or a file it names no longer valid for the new version, a login given twice ...), the old one serves on and the scripts print the new process's own messages and the way on in the package manager's output:

```
titer: titer-test-1461711.service still runs the binary before this upgrade (pid 1462195); the new one did not take over:
  titer: /tmp/titer-sd-pfzja4ft/titer.conf:9: unknown directive 'bogus_directive'
  titer[info]: upgrade: starting /tmp/titer-sd-pfzja4ft/titer (pid 1462227)
  titer[error]: upgrade: the new titer exited with status 1 (its messages are above); this titer goes on
titer: once the cause is fixed (titer -t as titer's user names it), systemctl --user restart titer-test-1461711.service starts the new binary
```

(the output of tests/integ/test_systemd.py, which runs those lines of the package against the shipped unit under a user's systemd, `TITER_SHOW_UPGRADE=1`, with a titer.conf the new process refuses; a packaged node names `titer.service` and `systemctl restart`.)

**Two upgrades in a row** need no pause between them under systemd: the hand-over starts the 20 s of `WatchdogSec=` anew, and the new process gives its first sign of life after 1 s. In packages up to 1.1.1-98 neither is so: several upgrades between such versions within 20 s can end in `Watchdog timeout (limit 20s)!`, a restart that cuts the open connections.

**A changed unit** is the exception under systemd. The binary upgrade keeps what systemd fixed at the unit's start: its sandbox (`RestrictAddressFamilies=`, `SystemCallFilter=`, `ProtectSystem=` ...), capabilities, limits and environment; the new process inherits them from the old one. Every start of `titer.service` and `titer@NAME.service` therefore records the unit files it was made from: its `ExecStartPost=` writes a hash of the unit file and its drop-ins (`FragmentPath` and `DropInPaths`, the administrator's own drop-ins included), with the unit's invocation id, to `/run/titer-unit/UNIT`. After `systemctl daemon-reload` the package scripts compare that record with the files installed now, for each running unit:

| Record against the installed unit files | What the package does |
|---|---|
| equal (same files, same invocation) | the binary upgrade by SIGUSR2 above: no connection refused or cut |
| different: the package changed the unit or a drop-in it ships, or a drop-in of one's own changed since the start | `systemctl try-restart UNIT`, a real stop and start with the unit as installed: open connections are cut and new ones refused for the time of the start |
| missing: a start by a version without the record (before this change), a record removed, a unit started without the `ExecStartPost=` line (a drop-in that empties it) | the same restart: whether the files changed cannot be told |

Before the restart the new binary checks the unit's configuration as the unit's user (its `ExecStart=` with `-t`). A configuration the new version refuses keeps the running titer: the binary upgrade is tried instead, which refuses it alike, and the output names the cause and the way on:

```
titer: titer.service was started from other unit files (or before their record), but the new binary refuses its configuration:
  titer: /etc/titer/titer.conf:36: unknown directive 'bogus_directive'
titer: once the cause is fixed, systemctl restart titer.service starts the new binary with the unit's sandbox
```

A restart prints one line (`titer: titer.service was started from other unit files (or before their record): restarted, systemd applies a unit's sandbox only at a start`). Both outputs are from packaging/test-unit-restart.sh (Debian 13, systemd 257.13, dpkg; the deb of this tree and variants of it made by `dpkg-deb`). On RPM systems the scripts run from the package being replaced (`%postun`), so the rule holds for upgrades from a version that has it; the upgrade to that version itself is a binary upgrade, and a unit change it brings takes effect at `systemctl restart titer`. Under OpenRC the post-upgrade script always runs `rc-service titer upgrade`: a changed /etc/init.d/titer (its `capabilities`, `command_user`) takes effect at `rc-service titer restart`. OpenWrt restarts titer at every upgrade.

**Unit files loaded first.** The scripts of the packages load the unit files the package installed or changed (`systemctl daemon-reload`, only under a running systemd) before they start, restart or compare a unit: the deb's postinst right after debhelper's section, that of titer-monitoring before its `try-restart` of Prometheus and Grafana; the rpm's `systemctl enable`, `%posttrans` and `%postun` reload before a start, and systemd's file trigger after the transaction. Earlier packages restarted a running Prometheus of titer-monitoring from the definition loaded before the upgrade, which then kept `NeedDaemonReload=yes`, and printed `The unit file, source configuration file or drop-ins of titer-prometheus.service changed on disk`; now `systemctl show -p NeedDaemonReload UNIT` says `no` after every installation, upgrade and removal. OpenRC and OpenWrt's procd read the service script at each call and keep no unit definitions; the same holds for the rc.d scripts of OpenBSD and FreeBSD.

| How titer runs | Upgrade | Rollback |
|---|---|---|
| package, systemd or OpenRC | the package manager installs the new binary and hands over by SIGUSR2: no connection is refused or cut (INSTALL.md "Upgrades"); under systemd a restart instead when the unit files differ from those of the unit's start (above) | the previous version installed by the package manager, handed over the same way |
| `make install` | the new binary at the same path, then `titerctl upgrade` | the previous binary at that path and `titerctl upgrade` |
| container | a new container from the new image; the old one drained (`docker exec NAME titerctl drain`) | the old image |

Before a fleet-wide upgrade one instance is upgraded and watched (the scrape target's `up`, `titer_connections_refused_total`, the log); a new titer.conf is checked with the new binary (`/usr/sbin/titer -t -c ...`) before it is installed, since a new version may refuse what an old one took (CHANGELOG.md lists such changes).

## Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `...: the user of line M again (each user once)` after an upgrade | a proxy_users file that names a user twice: older versions took both lines | one line per user, then `titer -t -c /etc/titer/titer.conf` |
| `the new titer exited with status 1 (its messages are above)` | an error in titer.conf or the rules for the new binary | the lines before it in the log; `titer -t -c /etc/titer/titer.conf` with the new binary |
| `the new titer was not ready within 60000 ms` | a large rule set or a slow network source | a longer `upgrade_timeout` |
| `cannot start /usr/sbin/titer: No such file or directory` | the binary moved (a package that changed the path, a wrapper) | the binary at the path titer was started from; a wrapper there only `exec`s titer |
| two titer processes for a long time after an upgrade | the old one drains long connections (up to `drain_timeout`, default 30 s; `drain_timeout 0` has no end) | `drain_timeout`; `titerctl conns` of the new one shows only its own; at the deadline the old one logs `drain: the deadline has passed; N connection(s) still open closed` and exits |
| `titerctl upgrade` answers `this titer was built without upgrade` | a build without the feature | a build with it, or a restart |
| a new listener below port 1024 does not open after an upgrade | the new process runs as `titer` without CAP_NET_BIND_SERVICE | the unit's `AmbientCapabilities=` (it has it), or a restart as root with `user` |
| counters fell to 0 at an upgrade | the new process starts its counters at 0 | expected; `rate()` and `increase()` handle it |
| connection ids jumped by about 16.7 million at an upgrade | the new process numbers from 2^24 above the old one's last id, so that the ids of the two stay apart | expected; the ids go on growing |
| rules added with `titerctl rules add` are gone after an upgrade | they live in the process's memory | the rules in a file or the fleet's source |
| `titerctl` shows nothing of the old process | the admin socket belongs to the new one | expected; the old one's connections end on their own |

## Undo

A binary upgrade is undone by the previous binary at the same path and another `titerctl upgrade` (or the package manager's downgrade); a setting applied by an upgrade by the old titer.conf and another upgrade. A drain cannot be called back: the process ends, and systemd (or the container runtime) starts a new one.
