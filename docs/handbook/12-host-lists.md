# 12. Host lists and blocklists

<!-- handbook: part III, kind task -->

This chapter covers formats and sources (files, directories, HTTP, Redis, Riak), a fleet.

## What it does and when to use it

A rule per name does not scale to the blocklists others publish, with hundreds of thousands of names. A host list does: `list NAME PATH` in titer.conf reads a file or a directory of files, and the rule condition `hostlist NAME` holds for a connection whose name is in it, at the cost of one look-up per label of the name whatever the list's size (a list of a million names took 42.8 MiB, and 71.2 MiB of resident memory at the peak while it was read). Typical uses: ads, trackers and malware off a guest network, a company's list of forbidden services, a list of the only names a group of devices may reach.

Rules and lists come from three kinds of source, mixed freely:

- **files and directories** on the titer machine, watched: a change is used at once. Feeds published over HTTPS are fetched by a fetcher outside titer (curl and a systemd timer below), which writes them into the list's directory;
- **Redis**: rules as a string, a list as a set, so that single names are added and removed; a message on `redis_channel` makes every titer reading that Redis reload at once: one write updates a whole fleet;
- **Riak**: a rule file or a list as the body of an object, fetched every `source_interval` with the ETag of the copy titer has.

titer itself fetches no plain `http://` or `https://` list: what it reads from the network is limited to the Redis and Riak protocols, which a site runs inside its own network, and a feed from the internet goes through a fetcher that can check it (its size, its age, a signature) before titer reads it.

## Diagram

![Rules and host lists come from three kinds of source: files in a directory that a fetcher fills from the published feeds and titer watches, Redis keys that an administrator changes and every titer of a fleet reads at once after a PUBLISH, and Riak objects that every titer fetches every source_interval](../img/list-sources.svg)

## What is needed

- titer with the features `lists` (host lists) and, for Redis and Riak, `netsrc`; both are in the default build and the packages (`titer -V`).
- For the fetcher: curl and systemd (any scheduler that runs a script works the same way).
- For a fleet: a Redis 6 or later (the checks ran against Redis 7.4.12) or a Riak KV 2.x or 3.x (the checks ran against 2.2.3 and 3.2.6) reachable from every titer, and an account on it that may only read titer's keys (below).

## Files

### Lists from files and the feeds that fill them

A list is a file or a directory; a directory's files are read in name order, hidden files and names ending in `~` left out, so a download in progress under a hidden name is never read. Each line is an entry in one of the formats:

| Format | A line looks like | Covers |
|---|---|---|
| `hosts` | `0.0.0.0 ads.example.com` (several names after one address too) | each name exactly |
| `plain` | `ads.example.com`, `*.ads.example.com`, `.ads.example.com` | the name exactly, the names below it, both (as `host` patterns) |
| `adblock` | `\|\|ads.example.com^` | the name and the names below it; exceptions (`@@`), options, paths and cosmetic filters are skipped |
| `auto` (default) | any of these, line by line by its look | as above |

`#` starts a comment (also after an entry; in adblock lists `!` and `[` too). Lines titer cannot use are skipped, counted, and the first is logged with its file and line; the rest of the list is used.

On the titer machine, as root: the configuration with two lists in directories, the rules, and a fetcher that keeps the directories filled.

```sh lab router
mkdir -p /etc/titer /var/log/titer /run/titer /var/lib/titer/lists/ads /var/lib/titer/lists/malware
cat > /etc/titer/titer.conf <<'EOF'
listen 192.168.1.1:3910 proxy name=lan
# each list: a directory the fetcher fills, every file in it read (format auto: by each line's look)
list ads /var/lib/titer/lists/ads
list malware /var/lib/titer/lists/malware format hosts
rules rules.conf
access_log /var/log/titer/access.log
admin 127.0.0.1:9180
admin_users none
admin_socket /run/titer/titer.sock
EOF
cat > /etc/titer/rules.conf <<'EOF'
# nothing on this machine (its metrics endpoint, other local services), as in chapter 4
dst 127.0.0.0/8,::1/128,169.254.0.0/16,fe80::/10 -> deny
hostlist ads     -> deny
hostlist malware -> deny alert log
*                -> allow
EOF
# the fetcher: each feed downloaded to a hidden name, renamed into place when it is complete
cat > /usr/local/sbin/titer-fetch-lists <<'EOF'
#!/bin/sh
# fetch the blocklists into the directories of titer's lists; titer reads a file once it is renamed into place
set -u
fetch() {   # URL DIRECTORY FILE
    curl -fsSL --max-time 120 --max-filesize 64M -o "$2/.$3" "$1" && [ -s "$2/.$3" ] &&
        mv "$2/.$3" "$2/$3" || { rm -f "$2/.$3"; echo "titer-fetch-lists: $1 not fetched" >&2; return 1; }
}
L=/var/lib/titer/lists
ok=0
fetch https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt "$L/ads" adguard.txt || ok=1
# URLhaus in hosts format (malware-filter); abuse.ch's own exports need an Auth-Key since 2026-10-21
fetch https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-hosts.txt "$L/malware" urlhaus.txt || ok=1
exit $ok
EOF
chmod 755 /usr/local/sbin/titer-fetch-lists
cat > /etc/systemd/system/titer-fetch-lists.service <<'EOF'
[Unit]
Description=fetch titer's blocklists
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/titer-fetch-lists
EOF
cat > /etc/systemd/system/titer-fetch-lists.timer <<'EOF'
[Unit]
Description=fetch titer's blocklists every 6 hours

[Timer]
OnBootSec=1min
OnUnitActiveSec=6h
RandomizedDelaySec=10min

[Install]
WantedBy=timers.target
EOF
/usr/local/sbin/titer-fetch-lists
titer -t -c /etc/titer/titer.conf | grep valid
systemctl restart titer
journalctl -u titer | grep -o 'list .*'
```
```
titer: configuration /etc/titer/titer.conf is valid: 1 listener(s), 4 rule(s) from 1 file(s), 2 list(s) with 4 name(s)
list ads: 2 name(s) from 1 file(s), 1 line(s) skipped (first: /var/lib/titer/lists/ads/adguard.txt:4: adblock exception rules are not used)
list malware: 2 name(s) from 1 file(s)
```

The timer is turned on with `systemctl enable --now titer-fetch-lists.timer`. A failed download leaves the old file in place (the script exits 1 and systemd records the failure: `systemctl status titer-fetch-lists`), so titer keeps the list it has. The adblock exception of the feed is skipped and logged: `allowed.example` is not in the list. A `hosts` entry covers only that name: `cdn.malware.example` passes; a `plain` list with `.malware.example` would cover the names below it.

| Value | Meaning | Here |
|---|---|---|
| `ads`, `malware` | the list names the rules use (`hostlist ads`); 1-31 of `A-Z a-z 0-9 _ -`, at most 64 lists | |
| `/var/lib/titer/lists/ads` | a directory: every file in it is part of the list (or one file) | the fetcher's target |
| `format hosts` | how each line is read; `auto` takes each line by its look | the URLhaus feed is a hosts file |
| the feed URLs | any list in one of the formats | AdGuard DNS filter, URLhaus |
| `OnUnitActiveSec=6h` | how often the feeds are fetched | the feeds' own update rate |

### A fleet: rules and lists from Redis

Many titers share one policy when their `rules` and `list` lines name a Redis key instead of a file. Rules are a Redis string (the text of a rules file), a list is a Redis set (one entry per member, in the list's format). On the Redis server (10.0.0.5), as its administrator (`redis-cli` takes the administrator's password from `REDISCLI_AUTH`): a user for titer that may read titer's keys and nothing else, the rules and a list.

```sh lab router needs=redis
R="redis-cli -h 10.0.0.5"
# titer's account: GET and SMEMBERS of the keys titer:*, SUBSCRIBE to titer:reload, nothing else
$R ACL SETUSER titer-src on '>Src-5ecret-7f3a' '~titer:*' '&titer:reload' +get +smembers +subscribe
$R SET titer:rules "$(cat <<'EOF'
hostlist ads -> deny
*            -> allow
EOF
)"
$R SADD titer:ads .ads.example tracker.example
```
```
OK
OK
2
```

The rules the key `titer:rules` holds (the same text as a rules file):

```titer-rules
hostlist ads -> deny
*            -> allow
```

On every titer of the fleet, titer.conf names the keys (the password is in this file only, which is therefore owned by root, group titer, mode 0640: readable for titer's user and root only; titer writes source URLs without it in its messages); `systemctl restart titer` then makes it a member of the fleet (the checks below do so on the lab's titer):

```titer-conf
listen 192.168.1.1:3910 proxy name=lan
rules redis://titer-src:Src-5ecret-7f3a@10.0.0.5:6379/0/titer:rules
list ads redis://titer-src:Src-5ecret-7f3a@10.0.0.5:6379/0/titer:ads format plain
# every source fetched again each minute; a message on this channel reloads them at once
source_interval 60s
redis_channel titer:reload
access_log /var/log/titer/access.log
admin_socket /run/titer/titer.sock
```

| Value | Meaning | Here |
|---|---|---|
| `titer-src`, `Src-5ecret-7f3a` | titer's Redis user and password (made with `openssl rand -base64 18`) | |
| `source_interval 60s` | how often every network source is fetched again; without a PUBLISH a change is seen within it | |
| `redis_channel titer:reload` | the channel each titer subscribes to on every Redis it reads; any message on it reloads all sources (`off`: none) | the default |
| `source_timeout` | connecting and each read and write of a fetch (default 3s); network source fetch: `source_timeout` per step, 10 times that in all | the default |
| `redis://USER:PASSWORD@HOST:PORT/DB/KEY` | a Redis key: `GET` for rules, `SMEMBERS` for a list; DB selected with `SELECT` when it is not 0 | 10.0.0.5, DB 0 |

A Redis user for titer needs only the commands of its use: sources `GET`, `SMEMBERS` and `SUBSCRIBE` (with the channel, `&titer:reload`), `events` `PUBLISH` on its channel, `account_redis` `HINCRBY`; each also `SELECT` for a DB other than 0.

#### The password from a file

The password can stay out of titer.conf: the URL names titer's Redis user with `USER@` and a file of the password with the query parameter `password_file=` after the key (every Redis URL of titer.conf takes it: sources, `proxy_users`, `events`, `account_redis`, the sinks). titer.conf then holds no secret; the file is the only copy on the machine:

```sh
# once, on every titer of the fleet: the password, one line, readable by titer's user only
install -m 0600 -o titer -g titer /dev/null /etc/titer/redis.pw
read -rs PW && printf '%s\n' "$PW" > /etc/titer/redis.pw && unset PW
```

```titer-conf
listen 192.168.1.1:3910 proxy name=lan
rules redis://titer-src@10.0.0.5:6379/0/titer:rules?password_file=/etc/titer/redis.pw
list ads redis://titer-src@10.0.0.5:6379/0/titer:ads?password_file=/etc/titer/redis.pw format plain
source_interval 60s
redis_channel titer:reload
```

| Value | Meaning |
|---|---|
| `titer-src@` | titer's Redis user, without a password in the URL (an inline password and `password_file` together are refused) |
| `?password_file=/etc/titer/redis.pw` | an absolute path; the file holds the password on one line of 1-127 bytes (its line break taken off), is a regular file of root or titer's user and readable by its owner only (mode 0600) |

The file is read at the start, by `titer -t` and at every reload, before any source is fetched: a new password goes into the file, then `titerctl reload` (or `systemctl reload titer`), and every connection made after it logs in with it; a file that cannot be read or is open to others makes the reload fail with its name, and the configuration in use stays. The password is never logged; `titerctl status` shows the URL with the file's path.

On a machine where titer's dns listener answers names (resolv.conf names titer), the host name of such a URL is not looked up through it, since its rules choose the answers: titer reads /etc/hosts, then asks the servers of `dns_upstream` directly, or else the nameservers of resolv.conf that are no address of the machine (a loopback stub such as 127.0.0.53 included). With none left the fetch fails (`HOST: a URL with a password_file is not resolved through titer's own dns listener, and resolv.conf names no other server`): `dns_upstream`, a line in /etc/hosts or an address in the URL settles it.

### Rules and lists from Riak

A Riak object holds a rule file or a list as its body; titer asks with the ETag of the copy it has, so an unchanged object costs a `304`:

```titer-conf
listen 192.168.1.1:3910 proxy name=lan
rules riak://10.0.0.6:8098/types/conf/buckets/titer/keys/rules
list ads riak://10.0.0.6:8098/types/conf/buckets/titer/keys/ads format plain
source_interval 60s
```

```sh
# once, on a Riak node: a bucket type without siblings for titer's objects
riak-admin bucket-type create conf '{"props":{"allow_mult":false}}'
riak-admin bucket-type activate conf
# the objects, written from any machine
curl -fsS -X PUT -H 'Content-Type: text/plain' --data-binary @rules.conf \
    http://10.0.0.6:8098/types/conf/buckets/titer/keys/rules
curl -fsS -X PUT -H 'Content-Type: text/plain' --data-binary @ads.txt \
    http://10.0.0.6:8098/types/conf/buckets/titer/keys/ads
```

A bucket type of Riak 2.x allows siblings unless it is made without them: a second `PUT` without the object's `X-Riak-Vclock` then keeps both versions, and titer refuses the object (at the start) or keeps the copy it fetched last (a warning). Buckets without a type (`riak://HOST/BUCKET/KEY`) do not allow siblings by default. Riak has no channel to announce a change: each titer sees it within `source_interval`. These commands and the URLs are those tests/integ/test_servers.py runs against Riak KV 2.2.3 and 3.2.6 (`make integ-servers`, opt-in, with Docker; Riak 3 spells the command `riak admin bucket-type`, and activates a new type a moment after its creation, once it has spread over the ring); the lab of this chapter has no Riak.

## Client side

The clients change nothing: they use the listener as before (chapters 4 to 9 show each way). What a denied client sees is the answer of the rule's `deny` (chapter 11): the 403 page for plain HTTP, the TLS alert for HTTPS.

## Checks

From a client, through the proxy: listed names are denied, the others pass.

```sh lab client
for h in ads.example pixel.tracker.example allowed.example malware.example cdn.malware.example www.example.com; do
  echo "$h $(curl -s -o /dev/null -w '%{http_code}' -x http://192.168.1.1:3910 http://$h/)"
done
```
```
ads.example 403
pixel.tracker.example 403
allowed.example 200
malware.example 403
cdn.malware.example 200
www.example.com 200
```

On the titer machine: the lists and their sizes, and what the access log says:

```sh lab router
titerctl lists
awk '{ print $5, $7, $8 }' /var/log/titer/access.log
curl -s http://127.0.0.1:9180/metrics | grep -E '^titer_host_denied_total'
```
```
list ads /var/lib/titer/lists/ads format auto: 0 entries added with list add
list malware /var/lib/titer/lists/malware format hosts: 0 entries added with list add
ads.example rule=2 denied
pixel.tracker.example rule=2 denied
allowed.example rule=4 ok
malware.example rule=3 denied
cdn.malware.example rule=4 ok
www.example.com rule=4 ok
titer_host_denied_total{host="ads.example"} 1
titer_host_denied_total{host="malware.example"} 1
titer_host_denied_total{host="pixel.tracker.example"} 1
```

`titerctl lists` names each list's source and format and the entries added at run time (`titerctl list add`, chapter 13).

The fleet: the titer machine takes the fleet's titer.conf of "Files" and is restarted:

```sh lab router needs=redis
cat > /etc/titer/titer.conf <<'EOF'
listen 192.168.1.1:3910 proxy name=lan
rules redis://titer-src:Src-5ecret-7f3a@10.0.0.5:6379/0/titer:rules
list ads redis://titer-src:Src-5ecret-7f3a@10.0.0.5:6379/0/titer:ads format plain
source_interval 60s
redis_channel titer:reload
access_log /var/log/titer/access.log
admin_socket /run/titer/titer.sock
EOF
chown root:titer /etc/titer/titer.conf
chmod 640 /etc/titer/titer.conf
titer -t -c /etc/titer/titer.conf | grep valid
systemctl restart titer
journalctl -u titer | grep -o 'redis 10.*'
```
```
titer: configuration /etc/titer/titer.conf is valid: 1 listener(s), 2 rule(s) from 1 file(s), 1 list(s) with 2 name(s)
redis 10.0.0.5:6379: subscribed to titer:reload: reloads on every message
```

From a client, the names of the Redis set are denied (`.ads.example` covers the names below it):

```sh lab client needs=redis
for h in www.ads.example tracker.example news.example; do
  echo "$h $(curl -s -o /dev/null -w '%{http_code}' -x http://192.168.1.1:3910 http://$h/)"
done
```
```
www.ads.example 403
tracker.example 403
news.example 200
```

One name more in the set, and a PUBLISH: every titer of the fleet reloads at once (here the titer machine asks through its own listener):

```sh lab router needs=redis
R="redis-cli -h 10.0.0.5"
$R SADD titer:ads news.example > /dev/null
$R PUBLISH titer:reload now > /dev/null
curl -s -o /dev/null -w 'news.example %{http_code}\n' -x http://192.168.1.1:3910 http://news.example/
journalctl -u titer | grep -o 'rules reloaded (a .*' | tail -1
```
```
news.example 403
rules reloaded (a source changed): 2 rule(s), 1 list(s) with 3 name(s)
```

## Logs and Grafana

Each read of a list is logged at level info with its size, and the first line it skipped:

```
titer[info]: list ads: 152031 name(s) from 3 file(s), 4127 line(s) skipped (first: /var/lib/titer/lists/ads/easylist.txt:12: not a ||NAME^ rule)
```

A reload logs what caused it (`a source changed` for a file, a PUBLISH or the poll, `SIGHUP`, `titerctl reload`) and the result; a source that cannot be fetched is a warning, and the copy fetched last stays:

```
titer[info]: rules reloaded (a source changed): 3 rule(s), 2 list(s) with 152035 name(s)
titer[warn]: redis://10.0.0.5:6379/titer:ads: 10.0.0.5:6379: Connection refused; using the copy fetched last
titer[warn]: redis 10.0.0.5:6379: no reload notifications (the connection was closed); polling every 60 s until it is back
titer[info]: redis 10.0.0.5:6379: subscribed to titer:reload: reloads on every message
```

Passwords never appear in titer's messages. In the access log a listed connection has the rule of the list (`rule=1 denied`); `titer_host_denied_total{host}` counts denials per name, `titer_rules` the rules in use, and the Grafana row "Hosts" of the dashboard (`packaging/monitoring/grafana/dashboards/titer.json`) shows the most denied names. An alert on a source that stays unreachable is set on titer's log (the warning repeats while it lasts).

## Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `N line(s) skipped` in the log | the feed has lines of another format (adblock exceptions, cosmetic filters, paths) | nothing, when the skipped lines are such rules; `format` set to the feed's own when `auto` misreads it |
| a name under a listed one passes | a `hosts` or `plain` entry covers the name only | a `plain` list with `.name`, or an adblock feed (`\|\|name^`) |
| the list does not change after the fetcher ran | the file was written in place under its final name, or into a directory titer does not read | the download to a hidden name, then `mv` (as the script); the directory named in `list` |
| `titer does not start` with a source error | a Redis or Riak source cannot be fetched at the start | the URL, the password, `redis-cli -h HOST --user titer-src GET titer:rules` with the password in `REDISCLI_AUTH` (`read -rs REDISCLI_AUTH; export REDISCLI_AUTH`; `--pass` would put it on a command line every local user can read); at the start titer refuses to run without its rules |
| `password_file /etc/titer/redis.pw: readable or writable by others than its owner (chmod 600: it holds secrets)` | the password file is open to its group or others | `chmod 600 /etc/titer/redis.pw` |
| `password_file /etc/titer/redis.pw: owned by another user than root or titer's` | the file belongs to another user (titer as root without `user` trusts only root's files) | `chown titer:titer /etc/titer/redis.pw` (the packaged service runs as titer) |
| `password_file /etc/titer/redis.pw: Permission denied` at a reload | a file of root's, which titer read at the start as root, and its own user cannot read | `chown titer:titer /etc/titer/redis.pw` |
| `password_file ...: expected one line of 1-127 bytes, the password` | an empty file, a second line, or a longer password | the password alone on one line |
| `redis URL: credentials are [USER]:PASSWORD@, or USER@ with ?password_file=PATH` | `USER@` without a password | `?password_file=PATH` after the key, or the password inline |
| `WRONGPASS` in the log after the password was changed in Redis | the file still holds the old password; the copies fetched last stay in use | the new password into the file, then `titerctl reload` |
| `NOPERM` from Redis in titer's log | the Redis user lacks a command or the key pattern | `ACL SETUSER` as above (`~titer:*`, `&titer:reload`, `+get +smembers +subscribe`, `+select` for a DB other than 0) |
| a change in Redis takes up to a minute | no PUBLISH, or `redis_channel off`, or the subscription was lost | `PUBLISH titer:reload now`; the log says "subscribed to titer:reload" when it is back |
| a Riak object is refused with `siblings` | a bucket type that allows siblings, and two writes without the vclock | a bucket type with `allow_mult false` (above), or the siblings resolved |
| a list file is reloaded only on SIGHUP, with a warning | more than 320 watched names (rule and list files, and the links they go through) | fewer files (one per list), or reloads by `titerctl reload` |
| `list ads: ... too large` | a file over 256 MiB (one configuration, rule or list file, one fetched source: 256 MiB) | the feed split, or a smaller feed |

## Undo

```sh
systemctl disable --now titer-fetch-lists.timer
rm /etc/systemd/system/titer-fetch-lists.service /etc/systemd/system/titer-fetch-lists.timer
rm /usr/local/sbin/titer-fetch-lists
rm -r /var/lib/titer/lists
```

The `list` lines and the rules that name them (`hostlist ads`) are removed together, then `systemctl reload titer`: a rule that names a list titer.conf no longer has is refused, and the reload with it. For a fleet, the keys are removed with `redis-cli DEL titer:rules titer:ads` once no titer reads them, and the user with `ACL DELUSER titer-src`.
