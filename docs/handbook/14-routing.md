# 14. Routing by domain

<!-- handbook: part III, kind task -->

This chapter covers marks, dev, bind, the classifier, upstream lists, load balancing, health checks, rate limits.

## What it does and when to use it

titer knows the name a connection is for before it connects, so a rule can choose the way to the destination by name: streaming over a second uplink, a partner's API from the one address the partner accepts, the company's domains through a VPN, and everything else by the default route, without touching DNS. The same rules send the connections of a reverse listener to a list of servers, balanced and health checked, and limit the bandwidth of a network or a service.

| Action | Effect | Needs |
|---|---|---|
| `mark N` | a firewall mark on the connection to the destination; an `ip rule fwmark` sends it through another routing table (FreeBSD: N is the routing table itself, a FIB below `net.fibs`, docs/INSTALL.md "FreeBSD"; OpenBSD: N is the routing table, SO_RTABLE, a table that exists) | `CAP_NET_ADMIN` (FreeBSD: none; OpenBSD: none in routing domain 0, a process outside it gets EPERM from SO_RTABLE for another table) |
| `dev IFNAME` | the connection bound to an interface (a VPN, a second uplink); FreeBSD: the routing table (FIB) of the interface, OpenBSD: the routing table of the interface's rdomain, whose route to the destination must leave through it, docs/INSTALL.md "FreeBSD" and "OpenBSD" | a route over that interface, `CAP_NET_RAW` (FreeBSD, OpenBSD: none) |
| `bind IP` | the connection made from this local address (an `ip rule from` routes it) | the address on this host |
| `bind classifier` | the address a classifier service names for the host | `classifier` in titer.conf |
| `upstream A,B,... lb rr\|weighted\|hash\|leastconn` | the connection sent to one of several servers instead of its destination | |
| `ratelimit RATE [per conn\|client\|rule]` | bandwidth of each direction | |

These apply in every listen mode, and a rule may combine them (`mark 0x2 ratelimit 10mbit per client`). A rule set written so starts with the names that take another way and ends with `* -> allow`: everything else follows the main routing table.

## Diagram

![A rule picks the way out per name: mark 0x2 makes policy routing send the connection over the second uplink, dev wan2 binds it to that interface, bind sets the source address that a source rule routes, bind classifier asks a service for that address; an upstream list sends the connection to one of several servers chosen by lb and skips those the health checks found down](../img/routing.svg)

## What is needed

- Linux with policy routing (`ip rule`, any distribution); a second uplink or a VPN interface for the routing part.
- titer's privileges: `CAP_NET_ADMIN` for `mark`, `CAP_NET_RAW` for `dev` (added to the systemd unit in a drop-in, chapter 15); `bind` and the rest need none.
- The build features `classifier` and `balance` (load balancing and health checks) and `ratelimit`, all in the default build and the packages.

## Files

The titer machine has its default route over uplink 1 (`eth1`, address 198.51.100.7) and a second uplink `wan2` (titer's address 100.64.0.2, the gateway 100.64.0.1). Uplink 2 gets a routing table of its own, and two rules send what is marked 0x2, and what comes from its address, through it; a default route over it with a high metric lets connections bound to `wan2` (`dev`) find a way out. As root:

```sh lab router os=linux
ip route add default via 100.64.0.1 dev wan2 table 2
ip rule add fwmark 0x2 lookup 2
ip rule add from 100.64.0.2 lookup 2
ip route add default via 100.64.0.1 dev wan2 metric 1000
ip rule show | grep 'lookup 2'
```
```
32764:	from 100.64.0.2 lookup 2
32765:	from all fwmark 0x2 lookup 2
```

On OpenBSD a rule's `mark N` is the routing table N itself (SO_RTABLE) and `dev` the table of the interface's routing domain: uplink 2 goes into a routing domain of its own, 2 (`rdomain 2` in /etc/hostname.wan2 keeps it), with its default route there; no rule for the source address exists, and none is needed for `mark` and `dev`:

```sh lab router os=openbsd
ifconfig wan2 rdomain 2
ifconfig wan2 inet 100.64.0.2/24 up
route -T 2 -qn add default 100.64.0.1
route -T 2 -n show -inet | awk '$1 == "default" { print $1, $2 }'
```
```
default 100.64.0.1
```

On FreeBSD a mark is the routing table itself (a FIB below `net.fibs`, here 3: the tables 0 to 2): uplink 2's interface is given the table 2 before its address, which puts its connected route in that table, and a default route of the table leads over it; `dev wan2` takes the interface's table. The routing tables of FreeBSD have no counterpart of `ip rule from` (a firewall's `setfib` or `route-to` does it): `bind` sets the address a connection leaves from, and the way it takes follows the table of the rule:

```sh lab router os=freebsd
ifconfig wan2 inet 100.64.0.2/24 -alias
ifconfig wan2 fib 2
ifconfig wan2 inet 100.64.0.2/24
setfib 2 route add default 100.64.0.1 > /dev/null
setfib 2 netstat -rn -f inet | awk '$1 == "default" { print $1, $2, $4 }'
```
```
default 100.64.0.1 wan2
```

(`ip route` and `ip rule` do not survive a reboot: the distribution's network configuration keeps them, for example `post-up` lines in /etc/network/interfaces: `post-up ip rule add from 100.64.0.2 lookup 2` for ifupdown, run by tests/integ/test_units_systemd.py.)

The classifier is a service of the site's own that names the source address for a host; titer asks it over a unix socket (`GET /cc HTTP/1.0` with `Host: NAME`) and it answers one line `CATEGORY<TAB>ADDRESS` (an HTTP head before it is allowed; `0.0.0.0` or `::` means the default route). A complete one, in Python, with its categories in the script:

```sh lab router
mkdir -p /etc/titer /var/log/titer
cat > /usr/local/sbin/titer-classifier <<'EOF'
#!/usr/bin/env python3
# the classifier of titer's "bind classifier": the source address for a host name, by category
import os, socketserver, sys

SOCK = sys.argv[1] if len(sys.argv) > 1 else "/run/titer-classifier/classifier.sock"
UPLINK2 = "100.64.0.2"                         # the categories that take uplink 2
CATEGORIES = {"streaming": (".netflix.com", ".nflxvideo.net", ".youtube.com"),
              "partner": ("api.partner.example",)}

def category(host):
    for name, patterns in CATEGORIES.items():
        for p in patterns:
            if host == p or (p.startswith(".") and (host.endswith(p) or host == p[1:])):
                return name
    return "default"

class Handler(socketserver.StreamRequestHandler):
    def handle(self):
        host = ""
        for line in self.rfile:                 # GET /cc HTTP/1.0, then Host:, then an empty line
            line = line.strip().decode("latin-1")
            if not line:
                break
            if line.lower().startswith("host:"):
                host = line[5:].strip().lower()
        c = category(host)
        addr = UPLINK2 if c != "default" else "0.0.0.0"
        self.wfile.write(f"HTTP/1.0 200 OK\r\n\r\n{c}\t{addr}\n".encode())

if os.path.exists(SOCK):
    os.unlink(SOCK)
socketserver.UnixStreamServer.allow_reuse_address = True
with socketserver.UnixStreamServer(SOCK, Handler) as s:
    os.chmod(SOCK, 0o660)
    s.serve_forever()
EOF
chmod 755 /usr/local/sbin/titer-classifier
```

It runs under systemd as titer's user, with a unit of its own. Its socket lies in a runtime directory of its own (`RuntimeDirectory=titer-classifier`, /run/titer-classifier): /run/titer is titer.service's, which systemd removes whenever titer stops or restarts, and a socket there would be gone after the first `systemctl restart titer`:

```sh lab router
cat > /etc/systemd/system/titer-classifier.service <<'EOF'
[Unit]
Description=classifier for titer's bind classifier
Before=titer.service

[Service]
User=titer
RuntimeDirectory=titer-classifier
RuntimeDirectoryMode=0750
ExecStart=/usr/local/sbin/titer-classifier /run/titer-classifier/classifier.sock
Restart=always

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable --now titer-classifier
for i in $(seq 50); do [ -S /run/titer-classifier/classifier.sock ] && break; sleep 0.1; done
```

The unit gives titer CAP_NET_BIND_SERVICE only; `mark` needs CAP_NET_ADMIN and `dev` CAP_NET_RAW, added in a drop-in (chapter 15; without it titer refuses the rules at the start):

```sh lab router
mkdir -p /etc/systemd/system/titer.service.d
cat > /etc/systemd/system/titer.service.d/capabilities.conf <<'EOF'
[Service]
AmbientCapabilities=CAP_NET_BIND_SERVICE CAP_NET_ADMIN CAP_NET_RAW
CapabilityBoundingSet=CAP_NET_BIND_SERVICE CAP_NET_ADMIN CAP_NET_RAW
EOF
systemctl daemon-reload
```

titer.conf: an HTTP proxy for the LAN, a reverse listener for a web service on three servers, the classifier and the health checks; the rules choose the way out (the first rule keeps the proxy's clients away from the titer machine's own services, chapter 4):

```sh lab router os=linux,freebsd
cat > /etc/titer/titer.conf <<'EOF'
listen 192.168.1.1:3910 proxy name=lan
listen 192.168.1.1:8080 reverse name=web
rules rules.conf
classifier /run/titer-classifier/classifier.sock
classifier_timeout 300ms
classifier_ttl 5m
# the upstreams of the rules: a TCP connection every second, down after 2 failures, up after 2 good checks
health_check tcp
health_interval 1s
health_timeout 1s
health_fall 2
health_rise 2
access_log /var/log/titer/access.log
admin 127.0.0.1:9180
admin_users none
admin_socket /run/titer/titer.sock
EOF
cat > /etc/titer/rules.conf <<'EOF'
dst 127.0.0.0/8,::1/128,169.254.0.0/16,fe80::/10 -> deny
# the reverse listener: three web servers in turn, one of them switched off
listener web             -> upstream 10.0.0.11:80,10.0.0.12:80,10.0.0.8:80 lb rr
# the way out, by name
host .netflix.com        -> mark 0x2 ratelimit 16MB per client
host git.corp.example    -> dev wan2
host api.partner.example -> bind 100.64.0.2
host ifconfig.me         -> bind classifier
*                        -> allow
EOF
titer -t -c /etc/titer/titer.conf | grep valid
systemctl restart titer
```
```
titer: configuration /etc/titer/titer.conf is valid: 2 listener(s), 7 rule(s) from 1 file(s)
```

On OpenBSD the partner's address is the one of uplink 2 itself: `bind` takes only addresses of titer's own routing domain there (Checks), so the rule chooses the interface, and its routing domain gives the connection that address:

```sh lab router os=openbsd
cat > /etc/titer/titer.conf <<'EOF'
listen 192.168.1.1:3910 proxy name=lan
listen 192.168.1.1:8080 reverse name=web
rules rules.conf
classifier /run/titer-classifier/classifier.sock
classifier_timeout 300ms
classifier_ttl 5m
# the upstreams of the rules: a TCP connection every second, down after 2 failures, up after 2 good checks
health_check tcp
health_interval 1s
health_timeout 1s
health_fall 2
health_rise 2
access_log /var/log/titer/access.log
admin 127.0.0.1:9180
admin_users none
admin_socket /var/run/titer/titer.sock
EOF
cat > /etc/titer/rules.conf <<'EOF'
dst 127.0.0.0/8,::1/128,169.254.0.0/16,fe80::/10 -> deny
# the reverse listener: three web servers in turn, one of them switched off
listener web             -> upstream 10.0.0.11:80,10.0.0.12:80,10.0.0.8:80 lb rr
# the way out, by name
host .netflix.com        -> mark 0x2 ratelimit 16MB per client
host git.corp.example    -> dev wan2
host api.partner.example -> dev wan2
host ifconfig.me         -> bind classifier
*                        -> allow
EOF
titer -t -c /etc/titer/titer.conf | grep valid
rcctl restart titer
```
```
titer: configuration /etc/titer/titer.conf is valid: 2 listener(s), 7 rule(s) from 1 file(s)
```

| Value | Meaning | Here |
|---|---|---|
| `0x2`, table `2` | the mark and the routing table of uplink 2 (any number titer and `ip rule` agree on) | |
| `wan2`, `100.64.0.2`, `100.64.0.1` | the second uplink's interface, titer's address on it, its gateway | |
| `classifier_timeout 300ms` | how long a connection waits for the classifier; then the default route | |
| `classifier_ttl 5m` | how long an answer is kept per name (classifier answers cached: 1024 names) | |
| `health_check tcp` | `tcp`: the server accepts a connection within `health_timeout`; `tls`: it also answers a ClientHello; `off` | |
| `health_fall 2`, `health_rise 2` | failures in a row that take an upstream down, good checks that bring it back | |
| `10.0.0.11:80`, ... | the servers of the list; `@WEIGHT` after one for `lb weighted` | 10.0.0.8 is switched off |

**Choosing among upstreams.** `lb` picks the server of each new connection:

| `lb` | Each new connection goes to |
|---|---|
| `rr` (default) | the next upstream, in turn |
| `weighted` | upstreams by their `@WEIGHT` (1-1000): exactly their share in every cycle, spread out |
| `hash` | the same upstream for the same client address (sticky sessions without cookies); when one goes down only its clients move, and they come back |
| `leastconn` | the upstream with the fewest open connections |

```titer-rules
listener public host www.example.com  -> upstream 10.0.0.10:443,10.0.0.11:443,10.0.0.12:443 lb leastconn
listener public host shop.example.com -> upstream 10.0.0.20:443,10.0.0.21:443 lb hash
listener public host api.example.com  -> upstream 10.0.0.30:443@3,10.0.0.31:443@1 lb weighted
listener public host old.example.com  -> upstream 10.0.0.40:8443 proxy_protocol v2
listener public host legacy.example   -> upstream 10.0.0.41:8080 proxy_protocol v1
listener public                       -> deny
```

```titer-check
listener public host www.example.com  => 1
listener public host shop.example.com => 2
listener public host api.example.com  => 3
listener public host old.example.com  => 4
listener public host legacy.example   => 5
listener public host other.example    => 6
```

Upstreams that are down are skipped; when every one left is down they are tried anyway. A connection whose attempt fails (refused, unreachable, `connect_timeout`) moves on to the next upstream before any of the client's data is sent, so the client does not notice. When no upstream of the rule can be reached, the connection ends (`connect-failed`): it never falls back to the destination's own addresses, which the rule did not send it to. Up and down state is kept per upstream address (upstream state: 4096 addresses) and shared by every rule that names it; health checks: 256 at a time, so a large fleet is checked in rounds. A name as upstream is resolved for every connection and has no up or down state; upstreams reached through `via` have none either (the proxy in between may reach what titer cannot).

**Bandwidth.** `ratelimit RATE` limits each direction to RATE (`10mbit`, `500kbit`, `2MB`; `MB` is 2^20 bytes): `per conn` (the default) each connection, `per client` all connections of one client address that match the rule together, `per rule` all connections of the rule together. A connection may run 0.1 s ahead (at least 16 KiB), so short transfers are not slowed; over longer times the rate is exact. A guest network, each guest at 10 Mbit/s and all guests together at 2 Mbit/s to a backup service, and each connection of a lab network at 1 MB/s:

```titer-rules
client 192.168.2.0/24 host .backup.example -> ratelimit 2mbit per rule
client 192.168.2.0/24                      -> ratelimit 10mbit per client
client 192.168.60.0/24                      -> ratelimit 1MB per conn
```

```titer-check
client 192.168.2.7 host nas.backup.example => 1
client 192.168.2.7 host www.example.com    => 2
client 192.168.60.9 host www.example.com    => 3
client 10.0.0.5 host www.example.com        => default
```

## Client side

The clients change nothing: they use the proxy (or the transparent setups of chapters 6 and 7, where the same rules route), and the web service's clients its address `http://192.168.1.1:8080/`. What a client of a routed connection notices is the address the server sees: a service such as `https://ifconfig.me/ip` shows it. The lab's servers answer `/ip` with the address they see, as ifconfig.me does, for every name.

## Checks

From a client, through the proxy: each name leaves by the way its rule chose (198.51.100.7 is uplink 1, 100.64.0.2 uplink 2):

```sh lab client
for h in www.example.com www.netflix.com git.corp.example api.partner.example; do
  echo "$h $(curl -s -x http://192.168.1.1:3910 http://$h/ip)"
done
```
```
www.example.com 198.51.100.7
www.netflix.com 100.64.0.2
git.corp.example 100.64.0.2
api.partner.example 100.64.0.2
```

The classifier: ifconfig.me is in no category, so its answer is the default route:

```sh lab client
curl -s -x http://192.168.1.1:3910 https://ifconfig.me/ip
```
```
198.51.100.7
```

A category of the script moved to it makes the next lookup take uplink 2, after `classifier_ttl` (here the cached answer is gone with a restart of titer, which leaves the classifier's socket in place):

```sh lab router os=linux,openbsd
sed -i 's/"partner": ("api.partner.example",)/"partner": ("api.partner.example", "ifconfig.me")/' /usr/local/sbin/titer-classifier
systemctl restart titer-classifier
for i in $(seq 50); do [ -S /run/titer-classifier/classifier.sock ] && break; sleep 0.1; done
systemctl restart titer
ls /run/titer-classifier
```
```
classifier.sock
```

On FreeBSD, sed(1) takes the suffix of -i as a word of its own (empty here), and service(8) restarts titer:

```sh lab router os=freebsd
sed -i '' 's/"partner": ("api.partner.example",)/"partner": ("api.partner.example", "ifconfig.me")/' /usr/local/sbin/titer-classifier
systemctl restart titer-classifier
for i in $(seq 50); do [ -S /run/titer-classifier/classifier.sock ] && break; sleep 0.1; done
service titer restart
ls /run/titer-classifier
```
```
classifier.sock
```

```sh lab client os=linux,freebsd
curl -s -x http://192.168.1.1:3910 https://ifconfig.me/ip
```
```
100.64.0.2
```

On OpenBSD the address the classifier now names, 100.64.0.2, lies in uplink 2's routing domain, and titer binds a source address only in its own: the connection fails, and titer's log says why (measured with titer 1.0.0 on OpenBSD 8.0; `bind` and `bind classifier` there take the addresses of titer's own routing domain only, so a second uplink in a routing domain of its own is chosen by `dev` or `mark`):

```sh lab client os=openbsd
curl -s -o /dev/null -w '%{http_connect}\n' -x http://192.168.1.1:3910 https://ifconfig.me/ip || true
```
```
502
```

```sh lab router os=openbsd
grep -o 'cannot bind the source address: .*' /var/log/daemon | tail -1
```
```
cannot bind the source address: Can't assign requested address
```

The reverse listener: the servers in turn, the one switched off left out once the checks found it down (each server answers with its address):

```sh lab router
for i in 1 2 3 4 5 6; do curl -s http://192.168.1.1:8080/; done | sort -u
curl -s http://127.0.0.1:9180/metrics | grep -E '^titer_backend_up'
journalctl -u titer | grep -o 'upstream 10.0.0.8:80 is down.*' | tail -1
```
```
hello from 10.0.0.11
hello from 10.0.0.12
titer_backend_up{backend="10.0.0.11:80"} 1
titer_backend_up{backend="10.0.0.12:80"} 1
titer_backend_up{backend="10.0.0.8:80"} 0
upstream 10.0.0.8:80 is down: connect-failed
```

The bandwidth of `ratelimit 16MB per client`, measured on a 32 MB download:

```sh lab client
curl -s -o /dev/null -w '%{speed_download}\n' -x http://192.168.1.1:3910 http://www.netflix.com/big |
  awk '{ r = $1 / 1048576; print (r > 15 && r < 17) ? "about 16 MiB/s" : r " MiB/s" }'
```
```
about 16 MiB/s
```

`titer --match` shows each rule's actions, for a name as for a client's connection:

```sh lab router
titer -c /etc/titer/titer.conf --match 'host www.netflix.com' 2> /dev/null
titer -c /etc/titer/titer.conf --match 'listener web' 2> /dev/null
```
```
rule 3 (/etc/titer/rules.conf:5): mark 0x2 ratelimit 16777216B per client
rule 2 (/etc/titer/rules.conf:3): upstream 10.0.0.11:80,10.0.0.12:80,10.0.0.8:80 lb rr
```

The actions are printed as titer holds them: rates in bytes per second, the upstream list as written.

## Logs and Grafana

The access-log line names the rule; the address the connection was made to is its fourth field (the upstream for a reverse listener). Changes of an upstream's state are logged:

```
titer[warn]: upstream 10.0.0.8:80 is down: connect-failed
titer[info]: upstream 10.0.0.8:80 is up
```

| Metric | Shows |
|---|---|
| `titer_backend_up{backend}` | 1 while an upstream of a list is up, 0 while checks or failed connections mark it down |
| `titer_backend_active{backend}` | connections open to that upstream (what `leastconn` balances) |
| `titer_bytes_total{direction}` | bytes relayed, `up` and `down`: a rate limit shows as a flat line |

An alert for a server that stays down: `min_over_time(titer_backend_up[5m]) == 0`; one for a list without any server up: `sum by (job) (titer_backend_up) == 0`. The Grafana row "Upstreams" plots both gauges per backend. With `log_level debug` each failed check is logged with its reason. A connection whose `mark`, `dev` or `bind` cannot be set (an IPv4 `bind` address for an IPv6 destination, a missing capability) is reset and logged as `connect-failed`.

## Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `connect-failed` for every connection of a `mark` rule | titer lacks `CAP_NET_ADMIN` | the capability in a drop-in (chapter 15); `titer -t` names it too |
| `connect-failed` for a `dev` rule | no route over the interface, or no `CAP_NET_RAW` | a route over it (as the default route with metric 1000 above), the capability |
| `connect-failed` for a `dev` rule on FreeBSD, titer's log says `dev: ...` | the interface is missing or down, has no address of the destination's family, or the routing table (FIB) of the interface has no route to the destination or one through another interface | `ifconfig IFNAME fib N` and a route over the interface in that table (`route -F N add ...`), or `mark` for a table without `dev` |
| a `mark` rule leaves by uplink 1 | no `ip rule fwmark` for the mark, or the table has no route | `ip rule show`, `ip route show table 2` |
| a `bind` rule leaves by uplink 1 | no `ip rule from ADDRESS` | the rule `ip rule add from 100.64.0.2 lookup 2` |
| `bind classifier` takes the default route for every name | the service does not answer within `classifier_timeout`, is not running, or its socket lay in /run/titer (removed with every stop of titer) | `ls -l /run/titer-classifier/classifier.sock`; `printf 'GET /cc HTTP/1.0\r\nHost: www.netflix.com\r\n\r\n' \| socat - UNIX-CONNECT:/run/titer-classifier/classifier.sock` |
| a classifier change takes minutes | answers are kept for `classifier_ttl` | a shorter `classifier_ttl`, or `titerctl upgrade` |
| one upstream gets no connections | it is down (`titer_backend_up` 0), or a `hash` that maps no client to it | the server; `log_level debug` shows why the checks fail |
| a CONNECT to a name ends with `connect-failed` although the name's own addresses answer | its rule has an `upstream` (or `via`) and none of them could be reached: titer never connects to the name's addresses directly instead | the upstreams; `titer_backend_up` |
| an upstream is never marked down | it is given as a name, through `via`, or beyond 4096 addresses | an address in the list |
| a rate limit seems not to apply to short transfers | 0.1 s of traffic (at least 16 KiB) may go ahead | nothing: over a longer time the rate is exact |

## Undo

```sh
systemctl disable --now titer-classifier
rm /etc/systemd/system/titer-classifier.service /usr/local/sbin/titer-classifier
ip rule del fwmark 0x2 lookup 2
ip rule del from 100.64.0.2 lookup 2
ip route flush table 2
ip route del default via 100.64.0.1 dev wan2 metric 1000
rm /etc/systemd/system/titer.service.d/capabilities.conf
systemctl daemon-reload
```

The routing actions are removed from the rules (`* -> allow` alone routes everything by the main table), the `classifier` and `health_*` lines from titer.conf, then `systemctl restart titer` (the classifier needs a new process; a reload applies the rest).
