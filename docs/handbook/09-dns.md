# 9. DNS listener

<!-- handbook: part II, kind task -->

This chapter covers titer as the LAN's DNS server: blocking by name without firewall rules, and steering names to an sni listener.

## What it does and when to use it

titer answers the clients' DNS queries. A refused name gets `0.0.0.0` (and `::` for AAAA), a blocklist answer, so nothing connects anywhere; a name that should go through titer (for a rate limit, a route, a log) gets titer's own address, and titer's `sni` listener (chapter 8) connects the client to the real server by the name in its TLS hello; every other query is forwarded to the real DNS servers unchanged. One rules file says which names go through titer and what happens to them there.

This works for devices that cannot be redirected or configured (TVs, phones on Wi-Fi, game consoles), needs no routing change, and works on a machine that is not the router: the DHCP server only hands out titer's address as the DNS server. A client that uses another DNS server (DNS over HTTPS in a browser, a hard-coded 8.8.8.8) is not affected: chapter 6 or 7, or a rule that refuses the DoH servers' names, covers that.

## Diagram

![A client asks titer's dns listener: www.tiktok.com is denied and gets 0.0.0.0, www.example.com is allowed and gets titer's own address 192.168.1.1, so the client connects to titer's sni listener on port 443, which resolves the name with the real DNS server and connects to it with the rule's actions; every other name is forwarded to dns_upstream 9.9.9.9 and the client connects directly](../img/dns-sni.svg)

![titer answers DNS queries: blocked, its own address, or forwarded](../img/mode-dns.svg)

## What is needed

- titer with the build features `dns` and (for the names sent to titer) the sni listener of the default build.
- Port 53 needs root or `CAP_NET_BIND_SERVICE` when titer starts (the unit gives it; with `user` titer opens the sockets first and then switches).
- The DHCP server of the LAN, to hand out titer's address as the DNS server.
- A real DNS server for titer itself (`dns_upstream`, and the titer machine's `/etc/resolv.conf`), never titer.

## Files

As root on the titer machine:

```sh lab router
mkdir -p /etc/titer /var/log/titer
cat > /etc/titer/titer.conf <<'EOF'
# DNS server for the LAN, and an sni listener for the names it sends to titer
listen 192.168.1.1:53 dns name=dns
listen 192.168.1.1:443 sni name=sni
listen 192.168.1.1:80 sni name=sni80
dns_upstream 9.9.9.9 149.112.112.112
rules rules.conf
default allow
dns_access_log yes
admin_socket /run/titer/titer.sock
admin 127.0.0.1:9180
admin_users none
access_log /var/log/titer/access.log
EOF
cat > /etc/titer/rules.conf <<'EOF'
# 1-3. DNS: refused names get 0.0.0.0, names to pass through titer get its address, Firefox's canary
# does not exist (NXDOMAIN), the rest is forwarded
listener dns host .tiktok.com,.tiktokcdn.com    -> deny log
listener dns host .example.com                  -> allow
listener dns host use-application-dns.net       -> deny close
# 4-5. what reaches the sni listeners
listener sni,sni80 host .example.com            -> ratelimit 2MB per client
listener sni,sni80                              -> deny
*                                               -> allow
EOF
titer -t -c /etc/titer/titer.conf | grep valid
systemctl restart titer
```
```
titer: configuration /etc/titer/titer.conf is valid: 3 listener(s), 6 rule(s) from 1 file(s)
```

A query is decided only by the rules that name its listener (`listener dns`): the `* -> allow` at the end and the sni rules never decide one, and a query no rule of the listener holds for is forwarded. `titer --match "listener dns host example.org"` says `forwarded`. A dns listener without `name=` is a plain forwarder. `use-application-dns.net` is Firefox's canary: when the LAN's DNS server says the name does not exist, Firefox's check of it says to leave DNS over HTTPS off, so that the queries go to the LAN's DNS server, titer. `deny close` on a dns listener answers NXDOMAIN without records, the signal Mozilla documents for networks; a plain `deny` gives 0.0.0.0, which Firefox 153 also takes as "not resolved" (its check counts 0.0.0.0, loopback and private addresses as local), older versions may not.

| Value | Meaning | Here |
|---|---|---|
| `192.168.1.1:53` | the DNS address the clients get from DHCP | |
| `9.9.9.9 149.112.112.112` | the real DNS servers queries are forwarded to, in turn (2 s each, then the next) | Quad9 |
| `deny log` | a blocked answer, and a line in titer's log for each | |
| `ratelimit 2MB per client` | what titer does with the names sent to it (any action of chapter 11) | |
| `dns_access_log yes` | each query in the access log (`no` keeps connections only, for a busy resolver) | |

How a query is answered:

- A name denied with `deny close` gets NXDOMAIN, without records, for every type.
- An allowed name gets the address the query came to: IPv4 for A, IPv6 for AAAA (a listener on `*:53` answers each client with the address it asked). A query that came over IPv4 gets an empty AAAA answer, and the other way round. `answer=IP,IP` on the listen line sets the addresses instead (titer behind a NAT, or an sni listener on another machine); `ttl=` sets the TTL of these answers (default 60 seconds).
- A denied name gets 0.0.0.0 and `::`, so that nothing connects anywhere. `deny_answer=titer` on the listen line answers it as an allowed name instead (the address the query came to, or `answer=`), so that the client's connection comes to titer, where the rules of the listener it reaches answer it: the built-in deny page over plain HTTP, a TLS alert over TLS. The query counts as `blocked` either way.
- Other types of these names (HTTPS, SVCB, MX, TXT) get an empty answer: a browser that asks for the HTTPS record of a site gets none, so it takes the A or AAAA answer and comes to titer.
- Forwarded queries are relayed as they are, with titer's own random ID and port per query; only a reply from the server it was sent to, with that ID and question, gets back to the client. A server that does not answer within 2 seconds is replaced by the next; with none answering the client gets SERVFAIL. TCP queries are forwarded over TCP. dns listener: 1024 forwarded queries at a time, 256 TCP clients, 2 s per server tried, 10 s for an idle TCP client (one that sends no query, or does not take its answer).
- Without `dns_upstream` titer forwards to the `nameserver` lines of `/etc/resolv.conf`, leaving out titer's own dns listeners. That is also what titer uses for its own lookups (sni listeners, names in `upstream` and `via`).

titer refuses a dns listener on a public address or on all addresses unless `open_proxy yes` is set: an open resolver answers anyone and is used to flood others with answers. The sockets are titer's own (not from systemd socket activation; a port in use is an error at the start), and a binary upgrade hands them to the new process.

## Client side

The DHCP server hands out `192.168.1.1` as the DNS server:

| DHCP server | Setting |
|---|---|
| dnsmasq | `dhcp-option=6,192.168.1.1` (and `port=0` when dnsmasq itself should answer no queries) |
| ISC Kea | `"option-data": [{"name": "domain-name-servers", "data": "192.168.1.1"}]` in the subnet |
| OpenWrt | Network, Interfaces, LAN, DHCP Server, Advanced Settings, "DHCP-Options": `6,192.168.1.1` |
| a home router | the "DNS server" field of its DHCP settings |

dnsmasq 2.91 and Kea of Debian 13 handed a client (busybox udhcpc) a lease that names 192.168.1.1 so, and dnsmasq with `port=0` answered no query (tests/integ/test_dhcp.py); on FreeBSD 15.2 the packages dnsmasq 2.93 and Kea 3.2.1 did the same for dhclient(8), the router's address in place of 192.168.1.1, and titer then answered the connectivity checks of the router profile, asked at that server, with the router's address.

A single machine without DHCP: `resolvectl dns eth0 192.168.1.1` (systemd-resolved; run under systemd 257 by tests/integ/test_units_systemd.py), or `nameserver 192.168.1.1` in `/etc/resolv.conf`. Windows 11: Settings, Network & internet, Ethernet, "DNS server assignment:" Edit, "Manual", "IPv4" on, "Preferred DNS" `192.168.1.1`, Save ("Preferred DNS over HTTPS" stays Off); or, as an administrator, `Set-DnsClientServerAddress -InterfaceAlias Ethernet -ServerAddresses 192.168.1.1` (undone with `Set-DnsClientServerAddress -InterfaceAlias Ethernet -ResetServerAddresses`). Windows then asked titer: a denied name got 0.0.0.0 and a name of `listener dns host .example.com -> allow` titer's address, through which Edge reached the page over the sni listener; "Automatic (DHCP)" in the same dialog undoes it (the dialog clicked through). Android (16): the Wi-Fi network's Modify, Advanced options, "IP settings" "Static" with its address and gateway, "DNS 1" `192.168.1.1`, Save; and Network & internet, "Private DNS" "Off". The phone's resolver then asked titer: a denied name got 0.0.0.0, and "Automatic" (the default) asked titer as well (titer has no DNS over TLS on port 853); in "Private DNS" a provider's hostname sends them past titer (with `dns.google` titer saw no query). Chrome and the resolver ask the DNS server of the phone's default network. Android keeps the mobile network up beside Wi-Fi (the developer option "Mobile data always active", on by default, even with mobile data off), and while Wi-Fi is not validated (Android's check of its internet access, done again each time Wi-Fi connects, also after the "Static" setting) the mobile network is the default network: its DNS server answers Chrome and the resolver, and titer sees no query (with Android's check pointed at a port that refuses, and in one run where Chrome loaded a denied name). With Wi-Fi the validated default network, Chrome 133 asked titer and showed `ERR_CONNECTION_REFUSED` for the answer 0.0.0.0 (A and AAAA records); with Wi-Fi only (no mobile network), Chrome asked titer (A, AAAA and HTTPS records) and showed `ERR_CONNECTION_REFUSED`. `adb shell dumpsys connectivity` names the default network ("Active default network" and its `IS_VALIDATED`). On phones with a mobile network, names are therefore denied on titer's proxy listener as well, not by DNS alone. Chrome keeps answers: a name asked before asks titer nothing until its answer expires (a check of it asks a new name each time and waits until Wi-Fi is the validated default network). Browsers with their own DNS over HTTPS (Chrome's secure DNS, Firefox's DNS over HTTPS) bypass titer: the `use-application-dns.net` rule turns Firefox's default off (Checks), and Firefox's policy `DNSOverHTTPS` (`Enabled` false: `network.trr.mode` 5) turns it off for managed machines.

## Checks

From a client: a refused name, a name sent to titer (its address), the same over TCP, and the HTTPS record of a name sent to titer, which is empty; the connection the client then makes reaches the site through the sni listener:

```sh lab client os=linux
dig +short @192.168.1.1 www.tiktok.com
dig +short @192.168.1.1 AAAA www.tiktok.com
dig +short @192.168.1.1 www.example.com
dig +short +tcp @192.168.1.1 www.example.com
dig +short @192.168.1.1 HTTPS www.example.com | wc -l
curl -sS -o /dev/null -w '%{http_code}\n' --resolve www.example.com:443:192.168.1.1 https://www.example.com/
```
```
0.0.0.0
::
192.168.1.1
192.168.1.1
0
200
```

On OpenBSD and FreeBSD, wc(1) pads its count to eight places:

```sh lab client os=openbsd,freebsd
dig +short @192.168.1.1 www.tiktok.com
dig +short @192.168.1.1 AAAA www.tiktok.com
dig +short @192.168.1.1 www.example.com
dig +short +tcp @192.168.1.1 www.example.com
dig +short @192.168.1.1 HTTPS www.example.com | wc -l
curl -sS -o /dev/null -w '%{http_code}\n' --resolve www.example.com:443:192.168.1.1 https://www.example.com/
```
```
0.0.0.0
::
192.168.1.1
192.168.1.1
       0
200
```

A name no rule decides is forwarded and answered by the real server; the status line of dig shows the answer:

```sh lab client
dig @192.168.1.1 www.wikipedia.org | grep -o 'status: [A-Z]*, id: [0-9]*' | cut -d, -f1
```
```
status: NOERROR
```

The access log has one line per query, after the answer was sent:

```sh lab router
grep ' dns rule=' /var/log/titer/access.log | awk '{ print $2, $4, $5, $7, $8, $9 }'
```
```
dns www.tiktok.com A rule=1 blocked rcode=NOERROR
dns www.tiktok.com AAAA rule=1 blocked rcode=NOERROR
dns www.example.com A rule=2 answered rcode=NOERROR
dns www.example.com A rule=2 answered rcode=NOERROR
dns www.example.com HTTPS rule=2 nodata rcode=NOERROR
dns www.wikipedia.org A rule=0 forwarded rcode=NOERROR
```

The decisions of a rule with `log`, and the connection of the sni listener:

```sh lab router
journalctl -u titer | grep -o 'dns: www.tiktok.com [A-Z]* from [0-9.]*: rule 1 .*' | sed 's/ from [0-9.]*:/:/'
grep -o 'sni .* www.example.com tls rule=4 ok' /var/log/titer/access.log | awk '{ print $1, $4, $5, $6, $7 }'
```
```
dns: www.tiktok.com A: rule 1 (/etc/titer/rules.conf:3): blocked
dns: www.tiktok.com AAAA: rule 1 (/etc/titer/rules.conf:3): blocked
sni www.example.com tls rule=4 ok
```

## Logs and Grafana

A query's access-log line: time (UTC), listener, client, name, type (`A`, `AAAA`, `HTTPS`, `SVCB`, else `typeN`), `dns`, the deciding rule (0: none), the answer kind, the answer's rcode, and the milliseconds from the query to the answer:

```
2026-11-13T09:12:40Z dns 192.168.1.23:40112 www.tiktok.com A dns rule=1 blocked rcode=NOERROR ms=0
2026-11-13T09:12:41Z dns 192.168.1.23:40113 example.org AAAA dns rule=0 forwarded rcode=NXDOMAIN ms=23
```

With `access_log ... json` the same fields are one JSON object (`time`, `listener`, `client`, `name`, `qtype`, `proto` `"dns"`, `rule`, `answer`, `rcode`, `ms`). A name that is no host name is never written (`-`).

| answer | meaning |
|---|---|
| `answered` | a rule of the listener allowed the name: titer's address (or `answer=`) |
| `blocked` | a rule denied the name: 0.0.0.0, `::` (titer's address with `deny_answer=titer`), or an empty answer for other types (rcode `NOERROR`); NXDOMAIN for `deny close` |
| `nodata` | an allowed name, but no address of the asked type: an empty answer |
| `forwarded` | the server's reply relayed; its rcode in the line (`NOERROR`, `NXDOMAIN`, `REFUSED`, ...) |
| `servfail` | no server answered (or 1024 queries were under way): titer's SERVFAIL |
| `refused` | not taken: a malformed query (`FORMERR`) or another opcode (`NOTIMP`) |

The metrics count every answered query, logged or not:

```sh lab router
curl -s http://127.0.0.1:9180/metrics | grep -E '^titer_dns_(queries|forward_failures)_total' | grep -v ' 0$'
```
```
titer_dns_queries_total{listener="dns",answer="answered"} 2
titer_dns_queries_total{listener="dns",answer="blocked"} 2
titer_dns_queries_total{listener="dns",answer="nodata"} 1
titer_dns_queries_total{listener="dns",answer="forwarded"} 1
```

| Metric | Shows |
|---|---|
| `titer_dns_queries_total{listener,answer}` | queries per dns listener and answer kind |
| `titer_dns_forward_failures_total` | tries of forwarded queries that got no usable reply (no answer within 2 s, a closed port, a bad TCP reply); the next server is asked, SERVFAIL after the last |

A rising `rate(titer_dns_forward_failures_total[5m]) > 0` with few `servfail` answers means a server of `dns_upstream` fails and the next one covers for it; the share of blocked queries for a Grafana panel:

```promql
sum(rate(titer_dns_queries_total{answer="blocked"}[5m])) / sum(rate(titer_dns_queries_total[5m]))
```

Firefox's canary check, run by Firefox itself (ESR 153; the lab drives it through its remote protocol, tests/integ/marionette.py, and calls the check of its module DoHHeuristics) on a client whose DNS server is titer: `disable_doh`. The access log has the query and its NXDOMAIN:

```sh lab client needs=firefox os=linux
r=$(mktemp)
echo 'nameserver 192.168.1.1' > "$r"
unshare -m sh -c "mount --bind $r /etc/resolv.conf && exec firefox-remote chrome '
  const m = ChromeUtils.importESModule(\"moz-src:///toolkit/components/doh/DoHHeuristics.sys.mjs\");
  resolve(await m.globalCanary());'"
```
```
"disable_doh"
```

On OpenBSD, without a mount namespace, the client's /etc/resolv.conf itself names titer while Firefox runs, and is put back after:

```sh lab client needs=firefox os=openbsd
cp /etc/resolv.conf /tmp/resolv.conf.before
trap 'cat /tmp/resolv.conf.before > /etc/resolv.conf; rm -f /tmp/resolv.conf.before' EXIT
echo 'nameserver 192.168.1.1' > /etc/resolv.conf
firefox-remote chrome '
  const m = ChromeUtils.importESModule("moz-src:///toolkit/components/doh/DoHHeuristics.sys.mjs");
  resolve(await m.globalCanary());'
```
```
"disable_doh"
```

```sh lab router needs=firefox
grep ' use-application-dns.net A ' /var/log/titer/access.log | awk '{ print $2, $4, $5, $7, $8, $9 }' | sort -u
```
```
dns use-application-dns.net A rule=3 blocked rcode=NXDOMAIN
```

## Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| every site through titer fails, titer logs "a name resolved to titer's own address" | the titer machine's `/etc/resolv.conf` points at titer | another DNS server there, or the names titer connects to in `/etc/hosts` |
| `titer -t`: the dns listener "would be an open resolver" | it listens on a public address or on all addresses | the LAN address, or `open_proxy yes` when meant |
| titer does not start: the port is in use | systemd-resolved or dnsmasq holds port 53 on that address | `ss -lunp 'sport = :53'`; dnsmasq `port=0`, or resolved's `DNSStubListener=no` |
| a device still reaches a refused site | it uses another DNS server (DoH, a fixed server) | the DoH names refused; chapter 6 for the device; `client` rules for it |
| `servfail` answers | no server of `dns_upstream` answered within 2 s | the route to them; `titer_dns_forward_failures_total` |
| a refused name still resolves for a while | the client or the browser cached the earlier answer | the TTL passes (titer's own answers have `ttl=`, 60 s) |
| no query lines in the access log | `dns_access_log no` | `dns_access_log yes` and `systemctl reload titer` |

## Undo

The DHCP server's DNS setting is set back first (clients keep the old server until their lease renews), then as root:

```sh lab router
systemctl disable --now titer
```
