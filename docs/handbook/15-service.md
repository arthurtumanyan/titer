# 15. Running as a service

<!-- handbook: part IV, kind task -->

This chapter covers systemd, an unprivileged user, capabilities, seccomp, Landlock.

## What it does and when to use it

titer runs as a long-lived service under systemd (the packaged `titer.service`), OpenRC (Alpine), procd (OpenWrt) or a container runtime. Whatever starts it, titer gives up what it does not need before it takes the first connection, in layers that each hold on their own:

| Layer | What it takes away | Set by | What it refuses, and how that shows |
|---|---|---|---|
| an unprivileged user | root: no file of another user, no way back to root (real, effective and saved ids change) | `User=titer` of the unit, `command_user` of OpenRC, `user titer` in titer.conf when started as root | a file titer's user may not read: a reload is refused with the file and `Permission denied` |
| capabilities | every capability but those the configuration needs: CAP_NET_BIND_SERVICE for ports below 1024, CAP_NET_ADMIN for tproxy listeners, `keep_client_ip`, quic listeners and `mark` rules, CAP_NET_RAW for `dev` rules | `AmbientCapabilities=` of the unit; titer cuts its bounding set itself | a reload that brings the first `mark` rule (the capability was given up): refused, a restart takes it |
| no-new-privileges | no program titer starts gains a privilege (setuid bits, file capabilities) | titer itself, always | `NoNewPrivs: 1` in /proc; file capabilities on the binary do nothing for a binary upgrade |
| seccomp | every system call titer does not make: mounts, namespaces, ptrace, module loading, bpf, keyrings, other architectures' calls, terminal `ioctl`s | `seccomp yes` (default) | the process ends with SIGSYS after one line naming the call; systemd starts it again |
| Landlock | every file outside titer's directories: `/home`, `/root`, `/var/lib` of other services, keys of others | `landlock yes` (default) | a file in a directory new since the start: the reload is refused, a restart takes the directory in (not below `/var/lib/titer/lists`, read beneath from the start when it is there) |
| the unit's sandbox | writing outside `/run/titer`, `/var/lib/titer`, `/var/log/titer`; devices, kernel tunables, other address families | titer.service | `EROFS` or `EACCES` for a path outside them (a drop-in adds `ReadWritePaths=`) |

**What the service changes on the machine.** The daemon changes nothing outside its own files. What a configuration asks of the machine (the nftables redirects and the policy routing of `firewall yes`, the forwarding of `forwarding`, chapters 6 and 7) is made as root by `titer system apply` before titer starts and in a reload (`ExecStartPre=+`, `ExecReload=+`; OpenRC's `start_pre` and `reload`; procd's start), and the redirects and routing are taken back by `titer system undo --stop` when the service stops, not when it restarts (the `ExecStop=` of titer-system.service, a oneshot unit that titer.service pulls in and that stops with it, `PartOf=`, while its own job is a stop, as `systemctl list-jobs` shows it; `stop_post` and procd's stop except for a restart): `systemctl restart`, a crash that `Restart=always` answers and a package upgrade (the binary handover, then a reload that loads the new version's ruleset in one nft transaction) keep the table, so that no connection passes outside titer in the gap; `systemctl stop`, `disable --now`, the shutdown and the removal take it back, also when titer has failed for good or waits for its next start after a crash. Under OpenRC and procd a start that fails after `titer system apply` (titer not ready within `TITER_WAIT` tenths of a second of /etc/conf.d/titer or `start_wait` seconds of /etc/config/titer, as when a listener cannot be opened) takes the changes back, and so does a stop of a titer that crashed; neither touches them while another titer of the same titer.conf runs (one started by hand). The start's apply (`titer system apply --start`, run before `titer -t`) takes back the firewall an earlier release loaded for a titer.conf refused for a transparent, tproxy or quic listener on a port of 1024 or above; a reload checks titer.conf first and leaves the loaded firewall to the running titer when it is refused, and a package upgrade takes such a firewall back with `titer system undo --low-port` where no running titer of root or the service user holds that target (its protocol, family, address and port; a socket on the any address holds the family's addresses), judging only the configuration that holds the loaded firewall (a real upgrade of the deb and of the rpm from a package of an earlier release is tested by packaging/test-lowport-upgrade.sh; titer(8), SYSTEM CHANGES; on FreeBSD a titer whose binary the upgrade replaced counts when it runs under the rc script's titer-supervise and daemon(8); on OpenBSD the holders are read from the kernel's file table, a replaced binary counts under a titer-supervise of root or `_titer`, and a divert-to target is held only by a socket bound to its exact address, with no any-address socket and no IPv4 in an IPv6 socket counting, so that a titer on 127.0.0.1 or on any address does not keep a redirect to another address; the package's `@exec-update` runs the command after the hand-over). A titer.conf with another error, which the apply does not find, has its firewall loaded by the start's apply and the start then fails at `titer -t` with the redirect in place: the LAN's connections to the redirected ports are refused, since they lead to a titer that does not run, and never passed around it (fail closed; tests/integ/test_fw_failclosed.py); the firewall stays until the next start's apply or `titer system undo`. Each change is recorded first, with its value before, in /var/lib/titer-system/changes.json (a directory of mode 0711 whatever the umask, so that titer's user reads the journal and the accepted plan; the journal of revision 56 and earlier, /var/lib/titer/changes.json, is moved there by the first command run as root, which is the unit's `titer system apply` or, on an upgrade of a running service, `titer system status` of the post-install script, and titer's own check at its start reads only the new place); `titerctl changes` lists it, `titerctl undo` takes everything back (forwarding to its value before). The removal of the package (deb `remove`, `dnf remove`, `apk del`, `opkg remove`) does the same, and purge removes the journal: the ruleset, the policy rules and routes and the sysctls are as before the installation. titer writes into the nftables table `inet titer` only; every other table stays as it is. Root acts on `firewall`, `firewall_*` and `forwarding` only in a titer.conf of root's, in a directory of root's, neither writable by others, with every directory above it root's and not writable by others: in a file titer's user owns they stop the start, while a titer.conf without them starts whoever owns it (`titer system apply` then changes nothing and leaves the journal as it is), as long as the owner of a directory root may not trust also owns the file: a titer.conf of root's in /etc/titer of titer's user is refused unread. Of titer.conf root reads only the text; the files it names (keys, users, pages) are titer's to read as its user and are checked by `titer -t` run as that user, not by `titer system apply`. The take-back after the stop and at the removal reads only the journal, which is root's, and works whatever titer.conf has become.

The service setup is the same for every way titer is put in the path (Part II): the listeners and rules of titer.conf change, the service does not. A titer that is only tried out (chapter 3) runs in the foreground; a titer that serves a network runs as described here.

## Diagram

![systemd starts titer as the user titer with only CAP_NET_BIND_SERVICE inside its sandbox (ProtectSystem=strict, PrivateTmp, SystemCallFilter, writable only /run/titer, /var/lib/titer, /var/log/titer); titer opens its sockets, logs and admin socket, switches to the user given by user when started as root, sets no-new-privileges, cuts its capabilities to those the configuration needs, installs its own system call filter and Landlock rules, and only then starts the workers that take connections](../img/service-layers.svg)

## What is needed

- A kernel with seccomp for the system call filter, on x86_64, i386, aarch64, arm, riscv64, mips (o32 and n64), ppc64 or s390x (elsewhere titer warns and runs without one; the audit record of a refused call needs Linux 4.14); Linux 5.13 or later with `landlock` among the active security modules for Landlock (`cat /sys/kernel/security/lsm`; without it titer warns and runs without rules).
- systemd for the packaged unit (a version that does not know one of its sandbox settings logs that and ignores it: systemd 257 with a setting of its future, tests/integ/test_units_systemd.py), or OpenRC, procd, a container runtime.
- The user `titer`: the packages make it (`packaging/systemd/titer.sysusers`, uid and gid chosen by the system); by hand `useradd --system --no-create-home --shell /usr/sbin/nologin titer`.
- Root (or the capabilities) at the start only, to open ports below 1024 and the files of root.

## Files

**The packaged unit.** `titer.service` (installed by the packages under /usr/lib/systemd/system, by `make install-systemd` under `$(PREFIX)/lib/systemd/system`: /usr/local/lib/systemd/system by default, /usr/lib/systemd/system with `PREFIX=/usr` as chapter 2 installs, together with the oneshot units `titer-system.service` and `titer-system@.service` that take the firewall back after a stop) starts titer as the user `titer` with CAP_NET_BIND_SERVICE alone and a sandbox; its settings, as shipped:

```sh doctest
d=$(mktemp -d); make -s install-systemd DESTDIR="$d" > /dev/null; make -s install-systemd DESTDIR="$d" PREFIX=/usr > /dev/null
(cd "$d" && find . -name 'titer*.service' | LC_ALL=C sort); rm -rf "$d"
```
```
./usr/lib/systemd/system/titer-system.service
./usr/lib/systemd/system/titer-system@.service
./usr/lib/systemd/system/titer.service
./usr/lib/systemd/system/titer@.service
./usr/local/lib/systemd/system/titer-system.service
./usr/local/lib/systemd/system/titer-system@.service
./usr/local/lib/systemd/system/titer.service
./usr/local/lib/systemd/system/titer@.service
```

```sh doctest
grep -E '^(Type|ExecStartPre|Restart|WatchdogSec|User|AmbientCapabilities|CapabilityBoundingSet|RuntimeDirectory|StateDirectory|LogsDirectory|NoNewPrivileges|ProtectSystem|PrivateTmp|RestrictAddressFamilies|SystemCallFilter|MemoryDenyWriteExecute)=' packaging/systemd/titer.service
```
```
Type=notify
ExecStartPre=+/usr/sbin/titer system apply --start -c /etc/titer/titer.conf
ExecStartPre=/usr/sbin/titer -t -c /etc/titer/titer.conf
Restart=always
WatchdogSec=20s
User=titer
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
RuntimeDirectory=titer
StateDirectory=titer
LogsDirectory=titer
NoNewPrivileges=yes
ProtectSystem=strict
PrivateTmp=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK
MemoryDenyWriteExecute=yes
SystemCallFilter=@system-service landlock_create_ruleset landlock_add_rule landlock_restrict_self seccomp
```

| Setting | What it does |
|---|---|
| `Type=notify` | `systemctl start` returns once the workers run and the listeners accept; `stop` and `titerctl drain` send `STOPPING=1` first |
| `ExecStartPre=... -t` | a configuration with an error does not start; the error is in `journalctl -u titer` |
| `ExecStartPre=+... system apply` | the firewall and forwarding of titer.conf made as root before titer starts (`firewall`, `forwarding`; nothing without them) |
| `Wants=titer-system.service` | the oneshot unit whose `ExecStop=... system undo --stop` takes the redirects back after a stop of titer (`PartOf=titer.service`), also of a failed titer, not after a restart or a crash (it runs only while `systemctl list-jobs` shows a stop job of titer-system.service); titer@NAME.service pulls in titer-system@NAME.service |
| `ExecReload=` | `titerctl reload`: `systemctl reload` returns once titer applied the change, and fails with titer's reason (chapter 13); SIGHUP where titer.conf has no `admin_socket` |
| `Restart=always` | titer started again after a crash, a watchdog kill, a seccomp kill or `titerctl drain` |
| `WatchdogSec=20s` | titer sends `WATCHDOG=1` every 10 s, each time only after every worker answered; a stuck worker stops the pings and systemd restarts titer (`Watchdog timeout` in the journal) |
| `User=titer` | titer starts as its user (no `user` directive needed) |
| `AmbientCapabilities=` | ports below 1024; tproxy, `keep_client_ip`, quic and `mark` add CAP_NET_ADMIN, `dev` CAP_NET_RAW (drop-in below) |
| `RuntimeDirectory=`, `StateDirectory=`, `LogsDirectory=` | /run/titer (pid file, admin socket), /var/lib/titer (lists), /var/log/titer (access log), owned by titer, the only writable paths |
| `ProtectSystem=strict` ... `SystemCallFilter=` | the sandbox: /etc/titer read-only, no devices, no kernel tunables, the system-service calls and Landlock's and `seccomp` (named one by one: systemd before 254, that of Debian 12 and EL9, ignores the group `@sandbox` that holds them; without them titer could not set its file system rules) only (titer's own filter is narrower; both apply) |
| `RestrictAddressFamilies=` | sockets of IPv4, IPv6, Unix and netlink only; netlink for the NFLOG group of `firewall_forward deny`, from which the drops are counted and every refused flow is logged (chapter 6; without `AF_NETLINK`, as in the units of revision 42 and earlier, `forward_drops.reason` is `sandbox`). The family is allowed always, not only with `deny`: a unit's settings are fixed at its start, before `titer system apply` reads titer.conf, and what a netlink socket may change is bounded by `CapabilityBoundingSet=` (without CAP_NET_ADMIN only reads, such as the routing table, which /proc shows anyway) |

**Capabilities for tproxy, quic, `mark` and `dev`**, a drop-in (`systemctl edit titer` writes it), only on a machine that uses one of these (CAP_NET_ADMIN lets titer change the network configuration; `dev` needs CAP_NET_RAW instead, named the same way):

```sh lab router
mkdir -p /etc/systemd/system/titer.service.d
cat > /etc/systemd/system/titer.service.d/capabilities.conf <<'EOF'
[Service]
AmbientCapabilities=CAP_NET_BIND_SERVICE CAP_NET_ADMIN
CapabilityBoundingSet=CAP_NET_BIND_SERVICE CAP_NET_ADMIN
EOF
systemctl daemon-reload
```

A file titer writes outside its three directories (an access log in /srv, for one) needs a line `ReadWritePaths=/srv/titer` in such a drop-in; with Landlock titer writes only beneath the directories its configuration names anyway.

**titer started as root by something else** (a script, a container as root, OpenRC without `command_user`): the `user` directive does the switch. On the titer machine, as root, an HTTP proxy that runs as `titer`, with the directories the unit would make; here a drop-in `User=root` stands for that something else, so that the checks below go through `systemctl` and `journalctl` as with the packaged unit (titer itself drops root and every capability it does not need, whatever the unit allows):

```sh lab router needs=user os=linux
mkdir -p /etc/titer
install -d -o titer -g titer -m 0750 /run/titer /var/log/titer
cat > /etc/titer/titer.conf <<'EOF'
user titer
listen 192.168.1.1:3910 proxy name=lan
rules rules.conf
access_log /var/log/titer/access.log
pid_file /run/titer/titer.pid
admin_socket /run/titer/titer.sock
seccomp yes
landlock yes
EOF
echo '* -> allow' > /etc/titer/rules.conf
titer -t -c /etc/titer/titer.conf | grep valid
mkdir -p /etc/systemd/system/titer.service.d
printf '[Service]\nUser=root\nGroup=root\n' > /etc/systemd/system/titer.service.d/root.conf
systemctl daemon-reload
systemctl restart titer
```
```
titer: configuration /etc/titer/titer.conf is valid: 1 listener(s), 1 rule(s) from 1 file(s)
```

On OpenBSD, titer started as root by rcctl(8) (the rc.d script with `rcctl set titer user root`, or a script of the site's own) switches to the packages' user `_titer` itself; the rc.d script makes /var/run/titer for it:

```sh lab router needs=user os=openbsd
mkdir -p /etc/titer
install -d -o _titer -g _titer -m 0750 /var/run/titer /var/log/titer
cat > /etc/titer/titer.conf <<'EOF'
user _titer
listen 192.168.1.1:3910 proxy name=lan
rules rules.conf
access_log /var/log/titer/access.log
pid_file /var/run/titer/titer.pid
admin_socket /var/run/titer/titer.sock
seccomp yes
landlock yes
EOF
echo '* -> allow' > /etc/titer/rules.conf
titer -t -c /etc/titer/titer.conf | grep valid
rcctl restart titer
```
```
titer: configuration /etc/titer/titer.conf is valid: 1 listener(s), 1 rule(s) from 1 file(s)
```

| Value | Meaning | Here |
|---|---|---|
| `user titer` | the user (with its group and supplementary groups) titer switches to after opening its sockets and files | the packages' user |
| `install -d -o titer ...` | the directories of the pid file, the admin socket and the log belong to titer: it removes the first two at the stop and makes new log files after a rotation | what `RuntimeDirectory=` and `LogsDirectory=` do |
| `User=root` (drop-in root.conf) | systemd starts titer as root; titer switches to `user` itself | the start by something else, for the checks |
| `seccomp yes` | the system call filter (`log`: every call allowed, the ones it would refuse logged; `no`: off); the default, written out here | |
| `landlock yes` | the file system rules (`no`: off); the default | |

Rules files, lists and their directories must be readable by titer's user (reloads read them as the user), and titer.conf too. Files titer opens as root (the access log, the pid file) are opened without following a link that its user, or anyone who may write their directory, could have planted; a file titer makes as root belongs to its user (mode 0640, directories 0750, the pid file 0644).

**OpenRC** (Alpine's package) does the same with `command_user="titer:titer"` and `capabilities= "^cap_net_bind_service"` in /etc/init.d/titer, the settings in /etc/conf.d/titer (`TITER_USER`, `TITER_CAPABILITIES`); `rc-service titer reload` runs `titerctl reload`, `rc-service titer upgrade` sends SIGUSR2. **procd** (OpenWrt) starts titer as root and the packaged titer.conf has `user titer` (chapter 19).

## Client side

Clients see nothing of this: the same listeners answer the same way. What changes for a client is only what a refused system call or file does to titer: a seccomp kill ends every connection of the process (systemd starts titer again within `RestartSec=1s`), a Landlock refusal fails a reload and leaves the rules in use.

## Checks

**Who titer runs as, and what it kept.** On the titer machine (the `running as user titer` line comes also from the packaged unit, which starts titer as that user: then the line ends in "started as that user: nothing to switch"):

```sh lab router needs=user os=linux
p=$(cat /run/titer/titer.pid)
ps -o user= -p "$p"
grep -E '^(NoNewPrivs|Seccomp|CapEff|CapBnd):' /proc/$p/status
journalctl -u titer | grep -o 'running as user titer\|seccomp: system call filter in place\|landlock: file system access restricted'
```
```
titer
CapEff:	0000000000000000
CapBnd:	0000000000000000
NoNewPrivs:	1
Seccomp:	2
running as user titer
landlock: file system access restricted
seccomp: system call filter in place
```

On OpenBSD, where the rc.d script logs titer's standard error to syslog (/var/log/daemon), the user, and pledge(2) and unveil(2) in place of the system call filter and Landlock:

```sh lab router needs=user os=openbsd
p=$(cat /var/run/titer/titer.pid)
ps -o user= -p "$p"
grep -oE 'running as user _titer|landlock: file system access restricted to [0-9]+ paths \(unveil\)|seccomp: system calls restricted by pledge' /var/log/daemon
```
```
_titer
running as user _titer
landlock: file system access restricted to 5 paths (unveil)
seccomp: system calls restricted by pledge
```

`Seccomp: 2` is the filter mode; port 3910 needs no capability, so none is left, also in the bounding set (a listener on port 443 would show CAP_NET_BIND_SERVICE used at the start and none kept either: the socket is open by then). The proxy works as before:

```sh lab client needs=user
curl -s -o /dev/null -w '%{http_code}\n' -x http://192.168.1.1:3910 https://www.example.com/
```
```
200
```

**What Landlock refuses.** A rules file in a directory that titer.conf did not name at the start (here /var/lib/titer) is outside the rules: the reload is refused with the reason, and the rules in use stay:

```sh lab router needs=user os=linux
install -d -o titer -g titer /var/lib/titer
echo 'host .example.org -> deny' > /var/lib/titer/extra.rules
echo 'rules /var/lib/titer/extra.rules' >> /etc/titer/titer.conf
titerctl reload 2>&1 || echo "reload refused"
journalctl -u titer | grep -o 'not reloaded.*extra.rules: Permission denied (titer.conf(5) landlock.*' | tail -1
sed -i '$d' /etc/titer/titer.conf
```
```
titerctl: not reloaded, the configuration and rules in use stay: /var/lib/titer/extra.rules: Permission denied (titer.conf(5) landlock: outside the file system rules; a directory new since the start needs a restart)
reload refused
not reloaded, the configuration and rules in use stay: /var/lib/titer/extra.rules: Permission denied (titer.conf(5) landlock: outside the file system rules; a directory new since the start needs a restart)
```

On OpenBSD unveil(2) takes the place of Landlock, and it hides what lies outside the paths titer named at its start: the file is reported as missing, not as refused:

```sh lab router needs=user os=openbsd
install -d -o _titer -g _titer /var/lib/titer
echo 'host .example.org -> deny' > /var/lib/titer/extra.rules
echo 'rules /var/lib/titer/extra.rules' >> /etc/titer/titer.conf
titerctl reload 2>&1 || echo "reload refused"
grep -o 'not reloaded (titerctl reload).*extra.rules: No such file or directory' /var/log/daemon | tail -1
sed -i '$d' /etc/titer/titer.conf
```
```
titerctl: not reloaded, the configuration and rules in use stay: /var/lib/titer/extra.rules: No such file or directory
reload refused
not reloaded (titerctl reload), the configuration and rules in use stay: /var/lib/titer/extra.rules: No such file or directory
```

A restart takes the new directory in (the start reads titer.conf and grants its directories); a binary upgrade does not, since the new process starts under the old one's rules.

**What the user may not read.** A rules file only root may read is refused at a reload by the file permissions; the message names no Landlock rule, since the file lies inside them:

```sh lab router needs=user
chmod 600 /etc/titer/rules.conf
titerctl reload 2>&1 || echo "reload refused"
chmod 644 /etc/titer/rules.conf
```
```
titerctl: not reloaded, the configuration and rules in use stay: /etc/titer/rules.conf: Permission denied
reload refused
```

**A capability given up.** titer kept no CAP_NET_ADMIN, since its first configuration had no `mark` rule; a reload that brings one is refused, and a restart (with the capability in the unit's drop-in) takes it:

```sh lab router needs=user os=linux
cp /etc/titer/rules.conf /etc/titer/rules.conf.good
printf 'host .backup.example -> mark 0x2\n* -> allow\n' > /etc/titer/rules.conf
titerctl reload 2>&1 || echo "reload refused"
mv /etc/titer/rules.conf.good /etc/titer/rules.conf
```
```
titerctl: not reloaded, the configuration and rules in use stay: /etc/titer/rules.conf:1: 'mark' needs CAP_NET_ADMIN, which titer does not have (with 'user', titer keeps it only when the rules it starts with use a mark)
reload refused
```

On OpenBSD the pledge(2) promise `wroute` takes the place of the capability: titer keeps it only when the rules it starts with use a mark:

```sh lab router needs=user os=openbsd
cp /etc/titer/rules.conf /etc/titer/rules.conf.good
printf 'host .backup.example -> mark 0x2\n* -> allow\n' > /etc/titer/rules.conf
titerctl reload 2>&1 || echo "reload refused"
mv /etc/titer/rules.conf.good /etc/titer/rules.conf
```
```
titerctl: not reloaded, the configuration and rules in use stay: /etc/titer/rules.conf:1: 'mark' needs the pledge promise "wroute", which titer keeps only when the rules it starts with use a mark
reload refused
```

**A refused system call** stops titer with one line on stderr and the call's number, and the kernel writes an audit record of type 1326 (`journalctl -k | grep type=1326`):

```
titer: seccomp: system call 272 is not allowed; titer stops (titer.conf(5) seccomp)
audit: type=1326 audit(1794577483.412:9237148): auid=4294967295 uid=998 gid=998 ses=4294967295 subj=unconfined pid=4242 comm="titer" exe="/usr/sbin/titer" sig=0 arch=c000003e syscall=272 compat=0 ip=0x7dbf76f274ed code=0x30000
```

That is a defect of titer (a call missing from its list; the number and the architecture belong in a report): `ausyscall 272` names the call, `seccomp log` keeps titer running meanwhile and logs every call the filter would refuse, `seccomp no` turns it off; both apply after a restart, since a binary upgrade cannot lift a filter. tests/integ/test_hardening.py runs a call the filter refuses on every thread and checks the stop, the record and the filter across upgrades; tests/integ/test_systemd.py runs the shipped units with the real service manager (the notifications, the watchdog, socket activation, the template).

**Before a machine takes traffic.** The checks of a production titer, each with where it is described:

| Item | What is checked | Where it is described |
|---|---|---|
| user | titer runs as its own user: `User=titer` in the shipped unit, `command_user` in the OpenRC script, uid 65532 in the image, or `user titer` when started as root; `ps -o user= -C titer` | this chapter, "Files" |
| capabilities | only CAP_NET_BIND_SERVICE by default; CAP_NET_ADMIN only for tproxy, `keep_client_ip`, quic listeners and `mark` rules, CAP_NET_RAW only for `dev` rules (`CapEff` in `/proc/PID/status`) | this chapter, "Files" |
| seccomp | `titer[info]: seccomp: system call filter in place` at the start, `Seccomp: 2` in `/proc/PID/status` | this chapter, "Checks" |
| Landlock | `titer[info]: landlock: file system access restricted to N directories`; a kernel without it logs a warning (`cat /sys/kernel/security/lsm`) | this chapter, "Checks" |
| open files | titer raises its open-file limit to about 6 descriptors per `max_connections` (8 with quic listeners), up to the hard limit; below that it warns at the start: `open-file limit N is low for max_connections M (needs about K)`. The shipped units set `LimitNOFILE=1024:1048576` (the OpenRC script `TITER_NOFILE`, default 1048576), above the 525888 the default 65536 needs with quic and dns listeners and 4 workers; systemd's own default hard limit, 524288, is below that. A higher one is `LimitNOFILE=` in a drop-in | chapter 25 |
| inotify | one inotify instance per titer process, one watch per directory of a rule file or list; `fs.inotify.max_user_instances` (512 per user on the test machine, Ubuntu 24.04) is far above what a few instances need | chapter 13 |
| admin endpoint | off in the packaged titer.conf (`titerctl` uses the control socket); when on, `admin` with `admin_users`, on loopback too (every local user reaches loopback) or on a management address; never reachable by proxy clients: a proxy listener on a LAN address with the admin endpoint on loopback needs a `dst` rule that denies loopback destinations (below) | chapters 17, 18 |
| open proxy | a proxy or socks listener on a public address (or all addresses) does not start without `proxy_users` unless `open_proxy yes`; on a LAN address titer starts without logins, so `proxy_users` is set there as well when not everyone on the LAN may use it | chapter 4 |
| logs | `access_log syslog` (the journal) or a file in `/var/log/titer`, rotated by the shipped logrotate file; titer's own messages go to the journal or syslog | chapter 17 |
| configuration | `titer -t -c /etc/titer/titer.conf` before every reload, as titer's user where it owns secret files (`runuser -u titer -- titer -t ...`; the unit's `ExecStartPre=` does it at the start); `/etc/titer` in the machine's backups or, better, in version control from which it is deployed | chapter 13 |
| monitoring | `/metrics` scraped, the alert rules of packaging/monitoring/alerts.yml loaded | chapter 17 |

A proxy on a LAN address that keeps its admin endpoint and other local services out of reach of its clients:

```titer-rules
dst 127.0.0.0/8,::1/128,169.254.0.0/16,fe80::/10 -> deny
*                                                -> allow
```

```titer-check
host intranet.example dst 127.0.0.1   => 1
host intranet.example dst 169.254.169.254 => 1
host www.example.com dst 192.0.2.10   => 2
```

The list is the site's: other metadata services (AWS over IPv6 `fd00:ec2::254`, Alibaba Cloud `100.100.100.200`) and other networks of the machine itself are added to the rule where they exist. In a network namespace with these addresses on a dummy interface (tests/integ/test_cloud_metadata.py; no real cloud instance), the rule above denied 169.254.169.254 through the proxy and the socks listener, while `fd00:ec2::254` and `100.100.100.200` were reached until they were added:

```titer-rules
dst 127.0.0.0/8,::1/128,169.254.0.0/16,fe80::/10,fd00:ec2::254/128,100.100.100.200/32 -> deny
*                                                -> allow
```

```titer-check
host intranet.example dst fd00:ec2::254       => 1
host intranet.example dst 100.100.100.200     => 1
host www.example.com dst 192.0.2.10           => 2
```

```titer-conf
listen 192.168.1.1:3910 proxy name=lan
proxy_users /etc/titer/proxy_users
admin 127.0.0.1:9180
admin_users /etc/titer/admin.users
admin_socket /run/titer/titer.sock
pid_file /run/titer/titer.pid
workers 4
rules rules.conf
access_log syslog json
```

## Logs and Grafana

The start writes one line for each layer; their absence says what is missing:

```
titer[info]: running as user titer (uid 998, gid 998)
titer[info]: landlock: file system access restricted to 11 directories (Landlock ABI 6)
titer[info]: seccomp: system call filter in place (seccomp yes, 157 instructions)
titer[info]: started 4 worker(s), 2 listener(s)
titer[warn]: landlock: this kernel has no Landlock (Linux 5.13 or later, lsm=landlock): Function not implemented; titer runs without file system rules
titer[warn]: pid_file /run/titer.pid: its directory /run is owned by uid 0, not by uid 998 that titer runs as; ...
```

| Metric | Shows |
|---|---|
| `titer_uptime_seconds` | seconds since the process started: a drop to 0 is a restart (a seccomp kill, a watchdog kill, a crash) or an upgrade |
| `titer_build_info{version}` | the version running: after a package upgrade, the new one |

An alert on restarts: `resets(titer_uptime_seconds[1h]) > 0` counts the times the uptime fell in the last hour. The Grafana dashboard shows the uptime in its first row.

## Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| the LAN's web connections fail while titer restarts, or for good after titer failed (`systemctl status titer`: failed, start limit hit) | the table `inet titer` stays across a restart and a crash, and while titer is failed (titer-system.service still active), so the redirected connections find no listener until titer is back | the cause in `journalctl -u titer`, then `systemctl start titer`; to let the clients go directly meanwhile, `systemctl stop titer` (titer-system.service takes the table back) |
| `systemctl stop titer` leaves the table `inet titer` loaded | titer-system.service is not active (`systemctl is-active titer-system.service`): titer.service started before an upgrade from a version without it, and the upgrade's `systemctl start titer-system.service` failed (the package's message names it) | `systemctl start titer-system.service` once, or `titerctl undo` as root |
| `seccomp: system call N is not allowed` in the journal, titer stopped | a system call titer's filter misses | a report with N and the architecture; meanwhile `seccomp log` and a restart |
| `not reloaded ... Permission denied (titer.conf(5) landlock: outside the file system rules ...)` | a rules file or list in a directory new since the start (below `/var/lib/titer/lists` only when that directory did not exist at the start) | `systemctl restart titer`, or the file beneath a directory titer.conf named at the start or beneath `/var/lib/titer/lists` |
| `not reloaded ...: Permission denied` without `landlock` | titer's user may not read the file or a directory on the way | `chmod`/`chgrp` so that titer's user reads it |
| `titer: access_log ...: ... is a link titer does not follow as uid 0` | a symbolic link in a log path that someone other than root could have made | the real path, or the link made by root in a directory only root may change |
| `bind: Permission denied` for a port below 1024 | no CAP_NET_BIND_SERVICE: a unit without `AmbientCapabilities=`, a `user` start without root | the unit's line, or start as root with `user` |
| `'mark' needs CAP_NET_ADMIN, which titer does not have` | the first `mark` rule after the start (titer kept only what its first rules needed) | the drop-in above (for the unit), then `systemctl restart titer` |
| titer stopped and nobody remembers stopping it | a process sent SIGTERM or SIGINT: the journal names it (`SIGTERM from pid N (uid U): stopping`; `from the kernel` for a terminal's interrupt key) | `ps -o pid,user,args -p N` while it still runs, the journal around that time for the unit or job behind N |
| `Watchdog timeout` in the journal, titer restarted | a worker stopped answering for 20 s (a bug or a hung host; a titer stopped by SIGSTOP shows it: tests/integ/test_units_systemd.py), or, in packages up to 1.1.1-98, several upgrades within 20 s ([chapter 16](16-upgrades.md)) | the journal before it; a report |
| a file titer should write in /srv fails with `Read-only file system` | the unit's `ProtectSystem=strict` | `ReadWritePaths=/srv/...` in a drop-in |
| `accept: Too many open files; new connections wait (at most one such line a second)` | accept failing for want of descriptors or memory: the listener pauses 100 ms and tries again (`ulimit -n` of the service, `titer_connections_active` against `max_connections` show which) | `LimitNOFILE=` in a drop-in, or a smaller `max_connections` |
| `socket: Too many open files (at most one such line a second; N more since the last one)`, the same with `pipe2:` | connections accepted that found no descriptor left for their upstream socket or their pipes: each fails (`error` in the access log); one line a second at most per worker, which counts the failures since the line before; once the failures stop, the last count follows within two seconds as `socket failed N more times since the last line (Too many open files)` | as for the `accept:` line above |
| `landlock: this kernel has no Landlock` | a kernel before 5.13 | a kernel with it, or accepted as a warning |
| `landlock: this kernel has Landlock turned off` | `landlock` not in the kernel's `lsm=` (`cat /sys/kernel/security/lsm`) | `lsm=` with landlock on the kernel's command line, or accepted as a warning |
| `landlock: a system call filter refuses Landlock's calls` | a unit of revision 6 or earlier: its `SystemCallFilter=@system-service` lacks Landlock's calls; or an earlier unit of revision 7 or later that names the group (`SystemCallFilter=@system-service @sandbox`) under systemd before 254 (Debian 12, EL9: `systemd-analyze verify` prints `Unknown system call group, ignoring: @sandbox`); or a container's seccomp profile | the unit of the package (`systemctl cat titer`: `SystemCallFilter=@system-service landlock_create_ruleset landlock_add_rule landlock_restrict_self seccomp`), a drop-in of one's own updated alike, `systemctl daemon-reload`, a restart |
| the start fails at `titer system apply` (`ExecStartPre=`) | the firewall cannot be loaded: nft missing, a policy rule or routing table of another program in the way | `journalctl -u titer`; `titer system show -c /etc/titer/titer.conf`; chapters 6 and 7 |
| `titer system apply: ... the file belongs to root, its directory /etc/titer to titer: not read` | titer.conf of root's in /etc/titer of titer's user (a partial `chown`): in a directory root may not trust only the directory owner's file is read, firewall directives or not | `ls -ld /etc/titer /etc/titer/titer.conf` shows the owners; one owner for both: `chown root:titer` on both, or `chown titer:` on both (chapter 18) |
| `titer system ...: ... refused (it is not titer's journal)` | /var/lib/titer-system/changes.json is not root's, is writable by others, is a link or names something titer never changes | the file examined and removed as root; what it names undone by hand |
| `firewall yes, but titer system apply has not loaded the table inet titer` in the log | titer started by hand or by a script without `titer system apply` (the check is made only by a titer that may read root's journal: root, or a user the journal's mode allows; the service's own user is refused and the check is left out, with one line at debug level) | `systemctl restart titer`, or `titer system apply -c FILE` as root before titer |
| `titer -t` as root: `... KEY ... belongs to uid N; it must belong to root or the user titer runs as` | the file belongs to titer's user, and titer.conf has no `user` line: as root, `titer -t` does not know the unit's `User=` | the check as the unit runs it: `runuser -u titer -- titer -t -c /etc/titer/titer.conf`; `titerctl` reads titer.conf as that of a service run as `titer` and takes these files |
| `titer system apply: /etc/titer/titer.conf (owner titer, mode 0640) is not root's or is writable by others; it sets firewall or forwarding directives ...` (or `the directory /etc/titer of ...`) | a firewall or forwarding directive in a titer.conf root may not trust: another user's, or writable by others | `ls -ld /etc/titer /etc/titer/titer.conf` shows the owners; `chown root:titer` and `chmod go-w` on both, or the directives taken out |
| the start fails with `Permission denied` for a file root made | the file is root's with mode 0600 (or 0640 for group root); the unit runs titer as its user | `chown titer: FILE` for its secrets (logins, keys), `chown root:titer` and mode 0640 for a titer.conf with passwords |

## Undo

`seccomp no` and `landlock no` in titer.conf and a restart turn titer's own layers off (not advised; the warnings say so at each start). A drop-in is removed with `systemctl revert titer` (or its file deleted and `systemctl daemon-reload`; the `User=root` one of the root start above with `rm /etc/systemd/system/titer.service.d/root.conf`); `systemctl disable --now titer` stops the service and its start at boot. `titerctl undo` (as root) takes back what the journal still holds; the removal of the package does it as well.
