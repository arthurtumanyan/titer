# 13. Changing rules live

<!-- handbook: part III, kind task -->

This chapter covers reload, inotify, `titerctl rules add`, what open connections keep.

## What it does and when to use it

The rules of a running titer change without a restart, in four ways:

| Way | What is read again | When to use it |
|---|---|---|
| a rules or list file written and renamed into place | every rule source (titer watches the files' directories) | the usual change, by hand or by a tool that writes files (Ansible, a Git checkout, a Kubernetes ConfigMap) |
| `systemctl reload titer`, `titerctl reload`, SIGHUP | titer.conf and every rule source | a change of titer.conf, or of a network source without waiting for `source_interval` |
| `titerctl rules add RULE`, `titerctl list add NAME PATTERN` | nothing: a rule or a list entry is added in memory, ahead of every source | a block now, before the files catch up (an incident) |
| a Redis PUBLISH on `redis_channel` | every rule source, on every titer of a fleet | a fleet (chapter 12) |

Every way follows the same rule: the new rule set is built and checked whole, and used only when all of it is good. New connections use it from then on; **connections already open keep the rules and settings they were accepted with** until they end, so a reload never cuts a transfer, an SSH session or a WebSocket. A change with an error changes nothing: the error is logged with the file, the line and the reason, the rules in use stay, and `systemctl reload` and `titerctl reload` fail with it. Nothing titer holds in memory is lost by a reload: counters, accounting, rules added with `titerctl rules add`, upstream health and rate limits stay.

## Diagram

![A connection opened before a reload keeps the rules it was decided with until it ends; the reload builds and checks the new rules and publishes them, the next connection is decided by them; a reload with an error is refused and the rules in use stay](../img/reload-timeline.svg)

## What is needed

- titer as installed (the reload commands need `admin_socket`, which the packaged titer.conf has; titerctl answers root and titer's user only).
- Nothing else: watching the files needs no setting (inotify; at most 320 watched names: rule and list files, and the names of the links they go through).

## Files

On the titer machine, as root: an HTTP proxy, a rules file (its first rule keeps the proxy's clients away from the titer machine itself, as in chapter 4), the control socket.

```sh lab router
mkdir -p /etc/titer /var/log/titer /run/titer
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
echo '.tiktok.com' > /etc/titer/blocked.list
titer -t -c /etc/titer/titer.conf | grep valid
systemctl restart titer
```
```
titer: configuration /etc/titer/titer.conf is valid: 1 listener(s), 3 rule(s) from 1 file(s), 1 list(s) with 1 name(s)
```

**A change of a rules file** is made next to the old file, checked, and renamed into place in one step, so titer never reads half a file; an editor that saves in place works too (titer waits for the writer to close), but a rename also leaves the old file whole when the check fails:

```sh
cp /etc/titer/rules.conf /etc/titer/rules.conf.new
vi /etc/titer/rules.conf.new
sed 's|^rules rules.conf$|rules rules.conf.new|' /etc/titer/titer.conf > /etc/titer/titer.conf.new
titer -t -c /etc/titer/titer.conf.new && mv /etc/titer/rules.conf.new /etc/titer/rules.conf
rm -f /etc/titer/titer.conf.new
```

titer sees the file written and closed, renamed into place, removed or touched, waits for more changes and reads every rule source again; rule file changes: 200 ms of quiet, at most 2 s after the first change. A rules file that is a symbolic link is followed (up to 4 links): a change of its target, or a replaced link on the way to it (as Kubernetes updates a mounted ConfigMap), is a change of the file.

**titer.conf** is read again by a reload only. A reload applies the limits (`max_connections`, `max_connections_per_client`), the timeouts (`hello_timeout`, `connect_timeout`, `idle_timeout`, `upgrade_timeout`, `drain_timeout`), `keepalive` (for connections made after it), `hello_max`, the rule sources (`rules`, `list`, `source_interval`, `source_timeout`, `redis_channel`), `default`, `log_level`, another `access_log` file or format, the `health_*` settings, `classifier_timeout` and `classifier_ttl`, `open_proxy`, `dns_upstream`, `dns_access_log`, `deny_page`, and the files of `proxy_users` and `admin_users` (read again even under the same name). Some settings need a new process: `user`, `workers`, `listen`, `admin`, `admin_socket`, `pid_file`, `error_log`, `access_log` to or from syslog, `classifier`, the `account_*` settings, `client_address`, `proxy_name`, `events`, a weaker `seccomp` and turning `landlock` off. A reload that changes them keeps their old values, names them, and `titerctl upgrade` (chapter 16) applies them without dropping a connection. A new `max_connections_per_client` counts the connections accepted from then on.

**Reloads and the service.** `systemctl reload titer` runs `titerctl reload` (the unit's `ExecReload=`): it returns once titer has applied the new configuration and rules, and fails, with titer's reason, when titer refused them, so a script can go on right after it. Where titer.conf has no `admin_socket`, the unit sends SIGHUP instead, which returns at once and reports nothing (the result is then in titer's log only). The OpenRC and OpenWrt init scripts do the same (`rc-service titer reload`, `/etc/init.d/titer reload`). `titerctl reload` waits at most 10 s: network sources still being fetched after that make it exit 1 with "the reload is still running", and the result goes to the log.

## Client side

The clients change nothing. A rule change reaches a client's next connection; what a denied client sees is the answer of the rule's `deny` (chapter 11).

## Checks

**A file changed.** On the titer machine, a rule renamed into place is in use within a moment (here the titer machine asks through its own listener). The check runs as titer's user, as the unit's `ExecStartPre=` does: run as root, `titer -t` refuses the logins file, which belongs to titer's user, unless titer.conf names that user (`user titer`):

```sh lab router
cat > /etc/titer/rules.conf.new <<'EOF'
dst 127.0.0.0/8,::1/128,169.254.0.0/16,fe80::/10 -> deny
host news.example -> deny
hostlist blocked  -> deny
*                 -> allow
EOF
sed 's|^rules rules.conf$|rules rules.conf.new|' /etc/titer/titer.conf > /etc/titer/titer.conf.new
runuser -u titer -- titer -t -c /etc/titer/titer.conf.new > /dev/null && mv /etc/titer/rules.conf.new /etc/titer/rules.conf
rm -f /etc/titer/titer.conf.new
curl -s -o /dev/null -w 'news.example %{http_code}\n' -x http://192.168.1.1:3910 http://news.example/
journalctl -u titer | grep -o 'rules reloaded (a source changed).*' | tail -1
```
```
news.example 403
rules reloaded (a source changed): 4 rule(s), 1 list(s) with 1 name(s)
```

**What an open connection keeps.** From a client, a large download (32 MB) that takes a few seconds (curl limits itself to 8 MB/s), in the background:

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

On OpenBSD and FreeBSD, netstat(1) in place of ss(8) (which only Linux has), and wc(1) pads its count to eight places:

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

On the titer machine, meanwhile, www.example.com is denied and titer reloaded; `systemctl reload` returns once the new rules are in use:

```sh lab router
cat > /etc/titer/rules.conf <<'EOF'
dst 127.0.0.0/8,::1/128,169.254.0.0/16,fe80::/10 -> deny
host www.example.com -> deny
host news.example    -> deny
hostlist blocked     -> deny
*                    -> allow
EOF
systemctl reload titer
titerctl conns | grep -c www.example.com
```
```
1
```

From the client: a new connection to the name is denied, while the download that started before the reload ends whole:

```sh lab client
curl -s -o /dev/null -w 'new: %{http_code}\n' -x http://192.168.1.1:3910 http://www.example.com/
for i in $(seq 100); do [ -s /tmp/big.out ] && break; sleep 0.1; done
echo "open before the reload: $(cat /tmp/big.out)"
```
```
new: 403
open before the reload: 200 32000000
```

**A change with an error** is refused, the reload fails with the reason, and the rules in use stay:

```sh lab router
cp /etc/titer/rules.conf /etc/titer/rules.conf.good
echo 'host broken.example -> aloow' >> /etc/titer/rules.conf
systemctl reload titer || echo "reload refused"
journalctl -u titer | grep -o 'not reloaded (.*' | tail -1
curl -s -o /dev/null -w 'news.example %{http_code}\n' -x http://192.168.1.1:3910 http://news.example/
mv /etc/titer/rules.conf.good /etc/titer/rules.conf
```
```
reload refused
not reloaded (titerctl reload), the configuration and rules in use stay: /etc/titer/rules.conf:6: unknown action 'aloow'
news.example 403
```

The edit with the error is undone by the copy kept before it (a rename: titer reads the good file again at once).

**A rule now, in memory.** `titerctl rules add` puts a rule ahead of every source, at once; it stays across reloads until titer stops, and `titerctl rules del N` removes the N-th added rule:

```sh lab router
titerctl rules add 'host .tracker.example -> deny'
titerctl list add blocked ads.example
titerctl rules show
curl -s -o /dev/null -w 'pixel.tracker.example %{http_code}\n' -x http://192.168.1.1:3910 http://pixel.tracker.example/
curl -s -o /dev/null -w 'ads.example %{http_code}\n' -x http://192.168.1.1:3910 http://ads.example/
titerctl rules del 1
titerctl list del blocked ads.example
journalctl -u titer | grep -o 'titerctl (uid 0, pid [0-9]*): rules add.*' | sed 's/pid [0-9]*/pid N/' | tail -1
```
```
rule added
added
1 titerctl:1: host .tracker.example -> deny
2 /etc/titer/rules.conf:1: dst 127.0.0.0/8,::1/128,169.254.0.0/16,fe80::/10 -> deny
3 /etc/titer/rules.conf:2: host www.example.com -> deny
4 /etc/titer/rules.conf:3: host news.example    -> deny
5 /etc/titer/rules.conf:4: hostlist blocked     -> deny
6 /etc/titer/rules.conf:5: *                    -> allow
pixel.tracker.example 403
ads.example 403
rule removed
removed
titerctl (uid 0, pid N): rules add host .tracker.example -> deny: done
```

A rule added this way is made permanent in a rules file (or the Redis key of a fleet), after which `titerctl rules del` removes the added copy; a restart (and a binary upgrade) starts without the added rules.

**A setting that needs a new process.** A reload says which settings changed but stay until `titerctl upgrade`:

```sh lab router os=linux,openbsd
echo 'workers 2' >> /etc/titer/titer.conf
titerctl reload
sed -i '/^workers 2$/d' /etc/titer/titer.conf
```
```
reloaded; changed but kept until titerctl upgrade: workers
```

On FreeBSD, sed(1) takes the suffix of -i as a word of its own (empty here):

```sh lab router os=freebsd
echo 'workers 2' >> /usr/local/etc/titer/titer.conf
titerctl reload
sed -i '' '/^workers 2$/d' /usr/local/etc/titer/titer.conf
```
```
reloaded; changed but kept until titerctl upgrade: workers
```

## Logs and Grafana

Every reload is logged with what caused it (`a source changed` for a file or a network source, `SIGHUP`, `titerctl reload`) and its result; every change made through titerctl with who made it:

```
titer[info]: rules reloaded (a source changed): 42 rule(s), 1 list(s) with 81234 name(s)
titer[error]: rules not reloaded (a source changed), the previous rules stay in use: /etc/titer/rules.conf:7: unknown action 'aloow'
titer[info]: configuration and rules reloaded (titerctl reload): 42 rule(s), 1 list(s) with 81234 name(s)
titer[warn]: /etc/titer/titer.conf: workers, listen changed; kept as they are until titerctl upgrade or a restart
titer[info]: titerctl (uid 0, pid 4121): rules add host ads.example.net -> deny: done
```

| Metric | Shows |
|---|---|
| `titer_rules` | the rules in use, added ones included: a step at every change |

An alert on a refused reload is set on titer's log (`not reloaded`), or on the exit status of the reload where a tool runs it (`systemctl reload` fails). The Grafana dashboard plots `titer_rules`; `changes(titer_rules[1h])` counts the changes of the last hour.

## Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| a changed file is not used | an error in it (the log says `not reloaded` with the line), or the file is not one titer.conf names | the error fixed; `titerctl rules show` lists every rule in use with its file and line |
| `systemctl reload titer` returns at once and says nothing about an error | titer.conf has no `admin_socket`: the unit falls back to SIGHUP | `admin_socket /run/titer/titer.sock` in titer.conf (a new process applies it), or the result read from the log |
| `systemctl reload` fails with `has no admin_socket` | a unit or script that runs `titerctl -c` against a titer.conf without it (the packaged unit falls back to SIGHUP) | `admin_socket` added, or the packaged unit |
| `titerctl: the reload is still running after 10 s` | a network source is slow | the result follows in the log; a longer `source_timeout` for large lists over slow links |
| a rule added with `titerctl rules add` is gone | titer was restarted or upgraded | the rule written into a rules file |
| a connection still passes after its name was denied | it was opened before the change and keeps its rules | `titerctl conns`, then `titerctl kill ID` closes it |
| a setting of titer.conf does not change | it is one of those a new process applies (the reload names it) | `titerctl upgrade` (chapter 16) |
| a rule file is reloaded only on SIGHUP, with a warning | more than 320 watched names | fewer files, or reloads by `titerctl reload` |

## Undo

Rules added at run time are removed with `titerctl rules del N` (N as `titerctl rules show` numbers the added ones) and `titerctl list del NAME PATTERN`, or by a restart. A file change is undone by the previous version renamed into place (a copy kept before the change: `cp rules.conf rules.conf.$(date +%F)`).
