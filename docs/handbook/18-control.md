# 18. Control: titerctl and the admin HTTP endpoint

<!-- handbook: part IV, kind task -->

This chapter covers every titerctl command and the admin HTTP endpoint.

## What it does and when to use it

A running titer is read and changed through two doors:

| Door | Who uses it | What it can do | Guarded by |
|---|---|---|---|
| `titerctl` on `admin_socket` | root and titer's user on the machine | every command: statistics, connections, rules and lists in memory, reload, upgrade, drain | the socket's mode 0600 and a check of the peer's uid; no password |
| the admin HTTP endpoint (`admin`) | Prometheus, scripts, dashboards | read only: `GET /metrics`, `GET /stats` | logins (`admin_users`), limits per address (chapter 17) |

Every change through titerctl is logged with who made it (the uid and pid), also when it is refused. titerctl is titer under another name (`/usr/sbin/titerctl` is a link to it), and `titer ctl COMMAND` is the same without the link (the static binary has none); `titerctl help` lists the commands.

## Diagram

![titerctl talks to the admin socket, mode 0600, answered for root and titer's user only, with every command; the admin HTTP endpoint serves /metrics and /stats read-only behind logins, guarded by limits per address; every change is logged with who made it](../img/control-paths.svg)

## What is needed

- `admin_socket` for titerctl (the packaged titer.conf has `admin_socket /run/titer/titer.sock`, titerctl's default); `-s PATH` names another socket, `-c FILE` reads it from a titer.conf.

## Files

On the titer machine, as root: a proxy with the control socket and a host list. The first rule keeps the proxy's clients away from the titer machine itself (chapter 4):

```sh lab router
mkdir -p /etc/titer /run/titer /var/log/titer
cat > /etc/titer/titer.conf <<'EOF'
listen 192.168.1.1:3910 proxy name=lan
list blocked /etc/titer/blocked.list format plain
rules rules.conf
access_log /var/log/titer/access.log
admin_socket /run/titer/titer.sock
EOF
cat > /etc/titer/rules.conf <<'EOF'
dst 127.0.0.0/8,::1/128,169.254.0.0/16,fe80::/10 -> deny
hostlist blocked -> deny
*                -> allow
EOF
echo 'tracker.example' > /etc/titer/blocked.list
```

```sh lab router
runuser -u titer -- titer -t -c /etc/titer/titer.conf | grep valid
systemctl restart titer
```
```
titer: configuration /etc/titer/titer.conf is valid: 1 listener(s), 3 rule(s) from 1 file(s), 1 list(s) with 1 name(s)
```

`titer -t` runs as titer's user, as the unit's `ExecStartPre=` does.

| Value | Meaning | Here |
|---|---|---|
| `admin_socket PATH` | titerctl's unix socket, mode 0600, answered for root and titer's user only | titerctl's default path |

## Client side

**titerctl** runs on the titer machine as root or as titer's user (`sudo titerctl ...`, or `sudo -u titer titerctl ...`). Its exit status: 0 done (the answer on standard output), 1 titer refused the command (the reason on standard error), 2 a usage error or titer cannot be reached, 3 the titer.conf of `-c` has no `admin_socket`. Each titerctl request is bounded: 8 KiB in, 2 s to arrive, 2 s to answer, 64 MiB out, `top` up to 100000 rows, one request at a time.

## Checks

Some traffic from a client first, and one long connection that stays open:

```sh lab client os=linux
curl -s -o /dev/null -w '%{http_code}\n' -x http://192.168.1.1:3910 https://www.example.com/
curl -s -o /dev/null -w '%{http_code}\n' -x http://192.168.1.1:3910 http://tracker.example/
( curl -s -o /dev/null --limit-rate 100k -x http://192.168.1.1:3910 http://www.example.com/big > /dev/null 2>&1 < /dev/null & )
for i in $(seq 50); do ss -Htn state established dst 192.168.1.1:3910 | grep -q . && break; sleep 0.1; done
ss -Htn state established dst 192.168.1.1:3910 | wc -l
```
```
200
403
1
```

On OpenBSD and FreeBSD, netstat(1) in place of ss(8) (which only Linux has), and wc(1) pads its count to eight places:

```sh lab client os=openbsd,freebsd
curl -s -o /dev/null -w '%{http_code}\n' -x http://192.168.1.1:3910 https://www.example.com/
curl -s -o /dev/null -w '%{http_code}\n' -x http://192.168.1.1:3910 http://tracker.example/
( curl -s -o /dev/null --limit-rate 100k -x http://192.168.1.1:3910 http://www.example.com/big > /dev/null 2>&1 < /dev/null & )
for i in $(seq 50); do netstat -n -p tcp | awk '$5 == "192.168.1.1.3910" && $6 == "ESTABLISHED"' | grep -q . && break; sleep 0.1; done
netstat -n -p tcp | awk '$5 == "192.168.1.1.3910" && $6 == "ESTABLISHED"' | wc -l
```
```
200
403
       1
```

**titerctl: reading.** `stats` is the `/stats` object, `metrics` the `/metrics` text, `top` the accounting tables, `conns` the open connections with their IDs, `status` titer's version (its first line):

```sh lab router
titerctl stats 0 | jq -c '.connections | {accepted, denied}'
titerctl metrics | grep '^titer_connections_denied_total '
titerctl top hosts 2 conns | awk '{ print $1, $2, $3 }'
titerctl conns | awk '{ print $2, $5, $6 }'
titerctl status | awk 'NR == 1 { print $1 }'
```
```
{"accepted":3,"denied":1}
titer_connections_denied_total 1
HOST CONNS DENIED
tracker.example 1 1
www.example.com 1 0
lan www.example.com relay
version
```

**titerctl: rules and lists in memory.** A rule ahead of every source and a list entry, both used at once and kept across reloads until titer stops; `rules show` numbers every rule with its origin, `lists` shows each list with its added entries:

```sh lab router
titerctl rules add 'host .ads.example -> deny'
titerctl list add blocked pixel.example
titerctl rules show
titerctl lists
titerctl reload
titerctl rules del 1
titerctl list del blocked pixel.example
```
```
rule added
added
1 titerctl:1: host .ads.example -> deny
2 /etc/titer/rules.conf:1: dst 127.0.0.0/8,::1/128,169.254.0.0/16,fe80::/10 -> deny
3 /etc/titer/rules.conf:2: hostlist blocked -> deny
4 /etc/titer/rules.conf:3: *                -> allow
list blocked /etc/titer/blocked.list format plain: 1 entry added with list add
  pixel.example
reloaded
rule removed
removed
```

**titerctl: a connection closed.** `kill ID` resets one connection (or ends one QUIC flow); its access-log line says `killed`:

```sh lab router
titerctl conns | awk '$5 == "www.example.com" && $6 == "relay" { print $1 }' > /run/titer/download.id
titerctl kill "$(cat /run/titer/download.id)" | sed 's/[0-9][0-9]*/ID/'
```
```
connection ID closed
```

```sh lab router
for i in $(seq 50); do grep -q ' killed ' /var/log/titer/access.log && break; sleep 0.1; done
grep -o 'www.example.com http rule=3 killed' /var/log/titer/access.log
titerctl help | head -3
```
```
www.example.com http rule=3 killed
stats [N]                         counters and the top N hosts and clients, as JSON
metrics                           counters in the Prometheus text format
top [hosts|clients] [N] [bytes|conns|denied]  the N largest (default: hosts, 20, bytes)
```

`reload`, `upgrade` and `drain` are chapter 16's (`titerctl drain [DURATION]` ends titer once its connections have, `titerctl upgrade` starts the binary again with the sockets handed over).

**Only root and titer's user.** Another user of the machine reaches neither the socket nor titer:

```sh lab local
# as an ordinary user of the titer machine (neither root nor titer), e.g. after: sudo -u nobody -s
titerctl -s /run/titer/titer.sock stats 0 2>&1 | grep -o 'Permission denied' || true
```
```
Permission denied
```

(/run/titer is titer's, mode 0750: the socket is not even reached; inside it, the socket's mode and titer's peer check refuse the same user.)

## Logs and Grafana

Every change is in titer's log with who made it, also when it is refused:

```
titer[info]: titerctl (uid 0, pid 4121): rules add host ads.example.net -> deny: done
```

The admin endpoint's own metrics, its refusals and its renders of /metrics and /stats, are chapter 17's; titerctl has none: its changes are in the log above.

## Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `titerctl: /run/titer/titer.sock: Permission denied (is titer running with admin_socket /run/titer/titer.sock?)` | not root nor titer's user | `sudo titerctl ...` |
| `titerctl: ... No such file or directory` | titer is not running, or titer.conf has no `admin_socket` or another path | `systemctl status titer`; `titerctl -c /etc/titer/titer.conf` reads the path |
| titerctl exits 3 | `-c FILE` names a titer.conf without `admin_socket` | the line added (a new process applies it) |

## Undo

Rules and entries added at run time are removed with `rules del` and `list del`, or by a restart; nothing else of this chapter outlives titer.

