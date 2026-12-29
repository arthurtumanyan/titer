# titer feature catalog

Each feature of titer is listed here with what it does, why it is there, the configuration that turns it on and a command that shows it. The IDs at the end of each entry lead to docs/FEATURES.md, where the tests that prove the behaviour are named; the full description of each directive is in titer.conf(5), the use cases and complete, tested setups for each kind of proxy are in the handbook (docs/HANDBOOK.md), with the parts not moved there yet in docs/ADMIN.md. The ideas behind the features are explained in handbook chapter 1, production use in docs/DEPLOYMENT.md, and every metric and `/stats` key in docs/MONITORING.md.

Every configuration block here is checked with `titer -t`, every `--match` table is run against the rules above it, and every command block is run with its output compared (`tests/doctest.py`, part of `make gate`). `tests/doccheck.py` fails when a feature ID of docs/FEATURES.md is missing here.

Contents: [What titer reads](#what-titer-reads) · [Listeners](#listeners) · [Rules](#rules) · [Routing](#routing) · [Upstreams and load balancing](#upstreams-and-load-balancing) · [Limits and timeouts](#limits-and-timeouts) · [Plain HTTP](#plain-http) · [Host lists and rule sources](#host-lists-and-rule-sources) · [Changes while running](#changes-while-running) · [Hardening](#hardening) · [systemd](#systemd) · [Logs](#logs) · [Monitoring and accounting](#monitoring-and-accounting) · [Control](#control) · [Building](#building) · [Documentation](#documentation) · [Relay core](#relay-core)

## What titer reads

titer decides on what a client sends before any encryption starts: the TLS ClientHello, the head of a plain HTTP request, or the QUIC Initial packets. Nothing is decrypted; the bytes go on unchanged.

### Hostnames

**What.** The name from the TLS SNI extension, the HTTP request target or Host header, or the ClientHello inside QUIC Initials. Names are lower-cased and one trailing dot is dropped; a name that breaks the hostname rules (characters, label and total length) counts as no name at all. **Why.** Rules match names, so every source of a name has to give the same, clean form.

```titer-rules
host www.example.com -> allow
nohost               -> deny
```

```titer-check
host WWW.Example.COM. => 1
client 192.0.2.9 => 2
```

IDs: F-HOST-NORM, F-HOST-INVALID, F-TLS-SNI, F-HTTP-HOST. More: ADMIN.md "Hostnames".

### TLS ClientHello

**What.** SNI, ALPN list, highest offered TLS version, presence of Encrypted Client Hello, and the parts of the JA4 fingerprint. A hello split over many records is put together first; inconsistent lengths, duplicate extensions and oversized fields are refused; SSLv2-compatible hellos are recognised. **Why.** Old TLS versions, ECH and client fingerprints are conditions of their own in rules.

```titer-rules
tls_max 1.1 -> deny alert
ech yes     -> allow log
alpn h2     -> allow
```

```titer-check
host old.example tls 1.0 => 1
host new.example tls 1.3 ech yes => 2
host web.example alpn h2,http/1.1 => 3
```

IDs: F-TLS-ALPN, F-TLS-VERSION, F-TLS-ECH, F-TLS-REASSEMBLY, F-TLS-LIMITS, F-TLS-STRICT, F-TLS-SSL2, F-TLS-MORE. More: DEVELOPER.md "Parsers".

### JA4 fingerprints

**What.** The JA4 fingerprint of each TLS hello (and of QUIC hellos, with the `q` prefix), equal to what Wireshark shows. SHA-256 for its hashed parts is built in. **Why.** Scanners and some malware keep their JA4 fingerprint while changing names.

```titer-rules
ja4 t13d190900_9dc949149365_* -> deny reset
* -> allow
```

```titer-check
host any.example ja4 t13d190900_9dc949149365_97f8aa674fd9 => 1
host any.example ja4 t13d1516h2_8daaf6152771_02713d6af862 => 2
```

IDs: F-JA4, F-SHA256. More: ADMIN.md "JA4".

### Plain HTTP requests

**What.** The target host of a request: the absolute-form URL, then the CONNECT authority, then Host. Requests that can be read in more than one way (two Host fields, folding, a bare LF, userinfo, a bad port) are refused, and so is a head larger than `hello_max`. **Why.** A request that a server reads differently from titer could reach a name no rule allowed.

```titer-conf
listen 0.0.0.0:8080 transparent name=web
hello_max 16k
```

IDs: F-HTTP-HOST, F-HTTP-STRICT, F-HTTP-LIMIT. More: ADMIN.md "Plain HTTP requests titer refuses".

### QUIC Initial packets

**What.** QUIC v1 and v2 client Initials: keys derived from the connection ID, header protection removed, the packet authenticated, and the CRYPTO stream reassembled across packets and datagrams in any order, up to 8192 bytes. AES-128-GCM, HMAC-SHA256 and HKDF are built in (no crypto library). **Why.** HTTP/3 runs over QUIC; without this, rules by name would not apply to it.

```titer-rules
proto quic host .googlevideo.com -> deny
proto quic ja4 q13d0310h3_*      -> deny
```

```titer-check
proto quic host r1.googlevideo.com => 1
proto quic host www.example.com ja4 q13d0310h3_55b375c5d22e_cd85d2d88918 => 2
```

IDs: F-QUIC-CRYPTO, F-QUIC-KEYS, F-QUIC-INITIAL, F-QUIC-REASSEMBLY. More: handbook chapter 7.

## Listeners

Each `listen` line names an address, a mode and optionally a name for rules (`listener NAME`). `*:PORT` serves IPv4 and IPv6 on one socket; `0.0.0.0:P` and `[::]:P` may also be used side by side (F-PROXY-DUALSTACK).

### transparent

**What.** Connections redirected by an nftables `redirect` rule; the original destination is read from the socket and the connection goes there, unchanged. **Why.** Clients need no configuration: the router decides.

```titer-conf
listen 0.0.0.0:299 transparent name=lan
listen [::]:299 transparent name=lan6
```

IDs: F-PROXY-TRANSPARENT, F-PROXY-NOMITM, F-PROXY-IPV6, F-PROXY-HTTP, F-PROXY-DUALSTACK, F-PROXY-LOOP. More: handbook chapter 6.

### tproxy

**What.** Like transparent, without address translation (nftables `tproxy`); with `keep_client_ip` the server sees the client's own address. Needs CAP_NET_ADMIN; without it titer refuses to start. **Why.** Servers that must see the real client, and setups where NAT is not wanted.

```titer-conf
listen 0.0.0.0:9443 tproxy keep_client_ip name=guests
```

IDs: F-PROXY-TPROXY, F-PROXY-KEEPCLIENT, F-PROXY-UNSUPPORTED. More: handbook chapter 7.

### handover

**What.** With the listen option `handover` titer decides a TCP connection by its first bytes, or a QUIC flow by its hello, and leaves it to the Linux kernel's forwarding from then on; with `firewall_flowtable` what the server sends goes from the uplink's card to the client ahead of the kernel's own chains. Nothing reaches the server before the decision, and without titer nothing passes. Rules that only a relay can follow (`upstream`, `via`, `ratelimit`, `header` and others) keep the connections they may match on the listener. Linux only, off by default. **Why.** A router whose processor should not touch every packet of every download.

```titer-conf
listen 0.0.0.0:299 transparent handover name=lan
listen 0.0.0.0:298 quic handover name=lan-quic
firewall yes
firewall_interfaces eth1
firewall_flowtable eth0
```

IDs: F-HANDOVER, F-HANDOVER-FIRSTBYTES, F-HANDOVER-RELAY, F-HANDOVER-FAILCLOSED, F-HANDOVER-CUT, F-HANDOVER-UPGRADE, F-HANDOVER-QUIC, F-HANDOVER-FLOWTABLE, F-HANDOVER-TRUST. More: handbook chapters 6 and 7.

### reverse

**What.** A public listener whose destination comes from the deciding rule's `upstream`; a connection no upstream rule covers is closed. **Why.** Several TLS sites on one address, each to its own servers, without holding their keys.

```titer-rules
listener public host www.example.com -> upstream 10.0.1.10:443,10.0.1.11:443
listener public                      -> deny close
```

```titer-conf
listen 0.0.0.0:443 reverse name=public
rules rules.conf
```

```titer-check
host www.example.com listener public => 1
host other.example listener public => 2
```

IDs: F-PROXY-REVERSE, F-ROUTE-UPSTREAM. More: handbook chapter 8.

### sni

**What.** The name in the TLS hello (or the HTTP Host) is resolved by titer and connected on the port the client used. Unknown names end as `resolve-failed`, slow lookups as `resolve-timeout`. **Why.** Together with a dns listener that answers with titer's address, clients reach titer by name only.

```titer-conf
listen 10.0.0.2:443 sni name=internal
```

IDs: F-SNI, F-RESOLVE. More: handbook chapters 8 and 9.

### proxy (HTTP proxy)

**What.** An explicit HTTP proxy (port 3910 in the examples): CONNECT tunnels (the rules see the TLS hello inside) and absolute-form requests passed on in origin form. `connect_mismatch` catches a CONNECT name that differs from the SNI inside, and a CONNECT to an address that is none of the SNI's addresses (looked up by titer; also on transparent and tproxy listeners). Logins with `proxy_users` (Basic, 407), a file or a Redis hash or Riak object; `proxy_user_features` gives each login http, connect, socks or udp (403, result `user-feature`). **Why.** Clients that are configured to use a proxy, and places where redirecting traffic is not possible.

```titer-rules
connect_mismatch yes -> deny
* -> allow
```

```titer-conf
listen 192.168.1.10:3910 proxy name=http
proxy_users /etc/titer/users
rules rules.conf
```

```titer-check
host a.example connect_mismatch yes => 1
host a.example => 2
```

IDs: F-HTTPPROXY, F-SELF-VIA, F-USERS-NET, F-USER-FEATURES, F-USERS-REVOKE, F-USERS-LIMIT, F-USERS-RETRY, F-USERS-CT. More: handbook chapters 4 and 19.

### socks

**What.** SOCKS5 CONNECT to IPv4, IPv6 and names, with RFC 1929 logins from `proxy_users`; the rules apply to the bytes inside the tunnel. UDP ASSOCIATE relays datagrams, each destination decided by the rules as `proto udp`. SOCKS 4 and 4a CONNECT on the same listener, without logins (SOCKS 4 has no password). **Why.** Applications that speak SOCKS but not HTTP proxies, and UDP for them.

```titer-conf
listen 192.168.1.10:1080 socks name=socks
```

IDs: F-SOCKS, F-SOCKS4, F-SOCKS-UDP. More: handbook chapter 5.

### quic

**What.** UDP flows taken by TPROXY, decided from the hello in their QUIC Initials, then relayed both ways. Plain UDP is decided as `proto udp`. Build feature `quic`; needs CAP_NET_ADMIN or CAP_NET_RAW. **Why.** Without it, HTTP/3 traffic passes by every rule.

```titer-conf
listen 0.0.0.0:299 quic name=q
listen [::]:299 quic name=q6
```

IDs: F-QUIC-RELAY, F-QUIC-BATCH, F-CTL-QUIC. More: handbook chapter 7.

### The firewall of the listeners

**What.** `firewall yes` has the service load the redirects of the transparent, tproxy and quic listeners into the nftables table `inet titer` (the only table titer writes), with the policy routing of TPROXY, and `forwarding` sets IP forwarding. Each change is recorded with its value before in /var/lib/titer-system/changes.json; the service's stop takes the redirects back, also of a titer that failed (its restart and a crash keep them, so that nothing passes outside titer in the gap), `titerctl undo` and the removal of the package everything. A chain `forward` resets the forwarded connections to the redirected ports that bypass titer, such as one opened while the table was missing, and leaves port forwards (DNAT) alone; each load of the table takes such connections out of connection tracking, so that flow offload cannot keep them past it. `titerctl changes` lists the journal, `titer system show` prints the ruleset for a firewall managed otherwise. Build feature `firewall`. **Why.** No firewall script to write and keep in step with the listeners, and nothing left on the machine after titer is gone.

```titer-conf
listen 0.0.0.0:299 transparent name=lan
listen 127.0.0.1:298 transparent name=local
firewall yes
firewall_interfaces eth1
forwarding ipv4
```

`firewall_ports all` (and `firewall_quic_ports all`) sends every port of the LAN's clients to titer, `firewall_forward deny` drops on the router the TCP and UDP titer still does not take (DNS to outside servers, VPNs, other ports; every other protocol passes), counted per protocol and port in `titer_forward_dropped_total`, and `firewall_bypass` names what may pass directly. **Why.** Without them a client's VPN or proxy on another port passes the router unseen.

`firewall_forward deny strict` refuses every other IP protocol as well (GRE, ESP, SCTP, IPv6 in IPv4) but ICMP and ICMPv6, and `firewall_bypass` then names the protocols that may pass (`gre`, `esp`, `proto/NUMBER`). Every refusal is visible per flow: the access log's `forward-denied` lines (the first refusal at once, then a count at most once a minute) and `forward_drops.top` of `/stats`. `titer system apply` loads the kernel module nfnetlink_log that the counting needs. **Why.** An application that stops working behind titer is explained where the administrator looks, never silently dropped.

IDs: F-SYSCHANGE, F-SYSCHANGE-GUARD, F-SYSCHANGE-FORWARD, F-SYSCHANGE-STRICT, F-FWLOG-FLOWS. More: handbook chapters 6, 7 and 15.

### dns

**What.** A DNS server on UDP and TCP. Queries are matched against the rules that name its listener: a denied name is answered blocked (0.0.0.0 and `::`, or with `deny_answer=titer` titer's address, so that the client's browser shows titer's 403 page), an allowed or routed one with titer's own address (or `answer=`), the rest forwarded to `dns_upstream`. Build feature `dns`. **Why.** Blocking by name for devices that cannot be redirected, and steering names to an sni listener.

```titer-rules
listener lan hostlist blocked -> deny
listener lan host .video.example -> allow
```

```titer-conf
listen 192.168.1.1:53 dns name=lan
dns_upstream 9.9.9.9 149.112.112.112:53
dns_access_log yes
list blocked /etc/titer/blocked.hosts format hosts
rules rules.conf
```

```titer-check
host tv.video.example listener lan => 2
host www.example.org listener lan => forwarded
```

IDs: F-DNS, F-DNS-FORWARD, F-DNS-LOG. More: handbook chapter 9.

### PROXY protocol in

**What.** `proxy_protocol` on a listener reads a PROXY v1 or v2 header first; its client address is the one rules and limits see. A connection without the header is reset. **Why.** titer behind a load balancer still sees who the client is.

```titer-conf
listen 10.0.0.2:8443 reverse proxy_protocol name=lb backlog=8192
```

IDs: F-PP-IN, F-PROXY-PP. More: handbook chapter 8.

## Rules

A rule is `CONDITIONS -> ACTIONS`. The first rule whose conditions all hold decides; the order is the file order, whatever kind the rule is. Nothing matches: `default allow` or `default deny`.

### Conditions

**What.** `host` (exact, `*.`, `.` and `*` patterns by whole labels), `hostlist`, `nohost`, `client` (CIDR lists; IPv4-mapped clients match IPv4 networks), `listener`, `proto`, `alpn`, `ja4`, `ech`, `tls_min`/`tls_max`, `connect_mismatch` and `time` (days, ranges, windows past midnight). **Why.** One file states who may reach what, when, and how it leaves.

```titer-rules
host .tiktok.com client 192.168.2.0/24 time mon-fri 07:00-15:00 -> deny
host *.example.com                                               -> mark 0x2
host example.com                                                 -> mark 0x3
listener guests proto http,tls                                   -> bind 192.0.2.10
time sat-sun 22:00-06:00                                         -> deny
```

```titer-check
host www.tiktok.com client 192.168.2.7 time tue 09:30 => 1
host www.tiktok.com client 192.168.2.7 time tue 16:00 => default
host a.example.com => 2
host example.com => 3
host x.test listener guests proto tls => 4
host x.test time sun 01:00 => 5
```

IDs: F-RULE-HOST, F-RULE-ORDER, F-RULE-CLIENT, F-RULE-LISTENER, F-RULE-PROTO, F-RULE-ALPN, F-RULE-JA4, F-RULE-ECH, F-RULE-TLSVER, F-RULE-NOHOST, F-RULE-TIME. More: titer.conf(5) "Conditions".

### Destination addresses

**What.** `dst` (CIDR lists): the address the connection goes to, which is the redirected destination, the address a proxy or SOCKS5 client asked for, or the address of the name it asked for. titer looks such a name up only when the matching reaches a `dst` rule, and tries a name's further addresses only when the rules decide them the same way; it never connects to an address the rules have not decided (a failed lookup ends a direct connection). **Why.** A proxy that others use reaches nothing it should not: titer's own machine, link-local neighbours, a cloud metadata service, the internal networks, also through a name that resolves there.

```titer-rules
host updates.example.com              -> allow
dst 127.0.0.0/8,::1/128,169.254.0.0/16 -> deny
dst 10.0.0.0/8 client 10.1.0.0/16      -> allow
dst 10.0.0.0/8                         -> deny
```

```titer-check
host updates.example.com dst 127.0.0.1 => 1
host evil.example dst 127.0.0.1 => 2
host metadata.example dst 169.254.169.254 => 2
host intranet.example dst 10.2.3.4 client 10.1.0.9 => 3
host intranet.example dst 10.2.3.4 client 192.0.2.1 => 4
host www.example.org dst 192.0.2.80 => default
host www.example.org => default
```

(`titer --match` without `dst` has no destination address, as for a name that cannot be resolved: no `dst` rule matches.)

IDs: F-RULE-DST. More: titer.conf(5) "Conditions" (`dst`).

### Actions

**What.** `allow`, `deny` (plain HTTP gets the 403 page of `deny_page`, TLS an `access_denied` alert, the rest a close), `deny close|reset|alert`, the routing actions below, `ratelimit`, `header`, and `log` (each decision of that rule logged at info). Wrong combinations are refused with file:line and a reason, never guessed. **Why.** The way a refusal looks matters: a reset fails fast, an alert or a page tells the user that the policy refused the site, not that the network broke.

```titer-rules
host .ads.example   -> deny reset
host .old.example   -> deny alert
host .watch.example -> allow log
```

```titer-check
host x.ads.example => 1
host x.old.example => 2
host x.watch.example => 3
```

IDs: F-RULE-ACTIONS, F-RULE-LOG, F-PROXY-DENY, F-PROXY-DEFAULT, F-RULE-ERRORS, F-RULE-SCALE. More: titer.conf(5) "Actions", handbook chapter 11, "deny, and what each client sees".

### Block pages

**What.** A plain HTTP request that a bare `deny` refuses gets 403 Forbidden on every listener: an HTML page for a browser (a request whose Accept names text/html), `Forbidden` as text for other clients. The page is built in, or the template of `deny_page` with the placeholders `{{host}}`, `{{rule}}`, `{{client}}`, `{{time}}` and `{{id}}`, each value HTML-escaped. A TLS connection that a bare `deny` refuses gets the TLS alert access_denied: the browser names the refusal (Firefox: SSL_ERROR_ACCESS_DENIED_ALERT) instead of an error about a connection cut short. `deny close` keeps the silent close. A proxy's or socks listener's `CONNECT` to a denied name gets 403 (SOCKS: reply 2) before any tunnel. A connection that fails gets an answer too: 502 or 504 with the error page (`error_page`, placeholders `{{status}}`, `{{reason}}`, `{{detail}}` as well) and `Proxy-Status`, the SOCKS reply code, or the TLS alert unrecognized_name or internal_error. **Why.** A user who meets a policy should see that it is one, with what the helpdesk needs (the rule, the time, the request number), not a network fault.

```titer-conf-part
deny_page /etc/titer/deny.html
pages_host pages.example.internal
```

The same pages under a name of the router's own (`pages_host`): `http://pages.example.internal/denied` and `/sign-in`, answered by titer before any rule, never relayed, and named by every dns listener with titer's address.

```titer-rules
host .tiktok.com,.facebook.com -> deny
host .ads.example              -> deny close
```

```titer-check
host www.facebook.com => 1
host x.ads.example => 2
```

The 407 of a proxy listener with logins and the 429 of a client over `max_connections_per_client` are pages as well (`auth_page`, `limit_page`).

IDs: F-DENY-PAGE, F-DENY-ALERT, F-ANSWERS, F-CONNECT-EARLY, F-ERROR-PAGE, F-AUTH-PAGE, F-LIMIT-PAGE, F-PAGES-HOST. More: titer.conf(5) `deny_page`, `error_page`, `auth_page`, `limit_page`, `pages_host`, "Actions" and ANSWERS, handbook chapter 11, "deny, and what each client sees", "Deny and error answers" and "Every refusal, and what the client sees".

### Trying rules without traffic

**What.** `titer --match FACTS` prints the rule that would decide a connection with those facts; `titer -t` checks a configuration and its rules and lists. **Why.** A rule change can be checked before a single client sees it.

```sh doctest
titer -c examples/titer.conf --match "host www.tiktok.com client 192.168.2.7 time tue 09:30"
titer -c examples/titer.conf --match "host www.example.org" ; titer -t -c examples/titer.conf | grep 'is valid'
```
```
rule 3 (examples/rules.conf:10): deny
rule 9 (examples/rules.conf:24): allow
titer: configuration examples/titer.conf is valid: 3 listener(s), 9 rule(s) from 1 file(s)
```

IDs: F-MATCH, F-CLI, F-EXAMPLES, F-COOKBOOK, F-CFG-VALUES, F-CFG-DEFAULTS, F-CFG-DIRECTIVES, F-CFG-ERRORS, F-RULE-SWAP. More: titer(8), handbook chapter 11, "Trying rules without traffic: --match".

## Routing

### mark, dev, bind

**What.** `mark N` sets a firewall mark (policy routing picks the table), `dev IFNAME` sends the connection out through one interface (on FreeBSD through the routing table of that interface), `bind IP` chooses the source address (the wrong family fails as `connect-failed`). **Why.** Split routing by name: one service over a VPN, another over a second uplink.

```titer-rules
host .netflix.com -> mark 0x2
host .corp.example -> dev wg0
host .mail.example -> bind 192.0.2.10
```

```titer-check
host www.netflix.com => 1
host git.corp.example => 2
host imap.mail.example => 3
```

IDs: F-ROUTE-MARK, F-ROUTE-DEV, F-ROUTE-BIND. More: handbook chapter 14.

### The classifier

**What.** `bind classifier` asks an external service (a unix socket) which source address a name should use; answers are cached for `classifier_ttl`, and a slow, missing or nonsensical answer gives the default route. **Why.** An outside program (for example one that measures uplinks) picks the path per domain.

```titer-rules
host .googlevideo.com -> bind classifier
```

```titer-conf
listen 0.0.0.0:299 transparent
classifier /run/classifier/cc.sock
classifier_timeout 300ms
classifier_ttl 10m
rules rules.conf
```

IDs: F-CLASSIFIER. More: handbook chapter 14 (`bind classifier`).

### Through another proxy

**What.** `via socks5://HOST:PORT` or `via http://HOST:PORT` connects through another proxy, asking it for the client's name so that it resolves it itself. A refusal resets the client and is logged as `via-failed`. **Why.** Some domains through an SSH tunnel or a partner's proxy, the rest directly.

```titer-rules
host .partner.example -> via socks5://10.0.0.5:1080
host .vendor.example  -> via http://proxy.vendor.example:3128
```

```titer-check
host api.partner.example => 1
host www.vendor.example => 2
```

IDs: F-VIA-SOCKS5, F-VIA-HTTP, F-VIA-FAIL, F-RESOLVE. More: handbook chapter 10.

### PROXY protocol out

**What.** `proxy_protocol v1|v2` on a rule sends a PROXY header with the client and the original destination before the client's bytes. **Why.** The server behind titer logs the real client without TPROXY.

```titer-rules
host api.example.com -> upstream 10.0.5.20:8443 proxy_protocol v2
```

```titer-check
host api.example.com => 1
```

IDs: F-PP-OUT, F-PROXY-PP. More: handbook chapter 8.

## Upstreams and load balancing

**What.** `upstream` lists one or more servers (addresses or names, names resolved per connection without blocking a worker). `lb rr|weighted|hash|leastconn` chooses among them; a failed attempt moves on to the next one before the client notices. `health_check tcp|tls|off` with `health_interval`, `health_timeout`, `health_rise` and `health_fall` marks servers down and up again; one state per server address is shared by all rules. **Why.** Several servers behind one name, with a dead one taken out without dropped clients.

```titer-rules
host www.example.com  -> upstream 10.0.1.10:443,10.0.1.11:443 lb rr
host shop.example.com -> upstream 10.0.2.10:443@3,10.0.2.11:443@1 lb weighted
host app.example.com  -> upstream 10.0.3.10:443,10.0.3.11:443 lb hash
host ws.example.com   -> upstream backend.example.internal:443,10.0.4.11:443 lb leastconn
```

```titer-conf
listen 0.0.0.0:443 reverse
health_check tls
health_interval 5s
health_timeout 2s
health_rise 2
health_fall 3
rules rules.conf
```

IDs: F-LB-RR, F-LB-WEIGHTED, F-LB-HASH, F-LB-LEASTCONN, F-LB-FAILOVER, F-LB-HEALTH, F-LB-STATE, F-HEALTH-TCP, F-HEALTH-TLS, F-HEALTH-OFF, F-RESOLVE. More: handbook chapter 14.

## Limits and timeouts

### Bandwidth

**What.** `ratelimit RATE [per conn|client|rule]`: each direction kept to the rate (within 5 % after a 0.1 s burst), for each connection, all connections of one client, or all connections of the rule. **Why.** A guest network or a large update must not fill the uplink.

```titer-rules
host .update.example -> ratelimit 100mbit per rule
client 192.168.60.0/24 -> ratelimit 2MB per client
```

```titer-check
host dl.update.example => 1
host www.example.org client 192.168.60.9 => 2
```

IDs: F-RATE-ACCURACY, F-RATE-SCOPE. More: handbook chapter 14.

### Connections and time

**What.** `max_connections` and `max_connections_per_client` enforced exactly; `hello_timeout` (decide without a name when the hello does not come), `connect_timeout`, `idle_timeout`. `keepalive` (default 60 s, then 3 probes 10 s apart) ends a TCP connection whose client or upstream vanished without a close, such as a pulled cable, after about 90 s (`client-gone`, `upstream-gone`), also in the middle of a download, instead of at `idle_timeout`; a client that only stops reading for a while (a paused video) is not ended by it. A connection whose timer cannot be set (out of memory) is closed at once rather than left without a deadline. **Why.** One client, or many silent ones, cannot use up titer.

```titer-conf
listen 0.0.0.0:299 transparent
max_connections 20000
max_connections_per_client 512
hello_timeout 5s
connect_timeout 10s
idle_timeout 5m
keepalive 60s 10s 3
```

IDs: F-PROXY-LIMITS, F-PROXY-TIMEOUTS, F-KEEPALIVE, F-TIMER-FAULTS. More: titer.conf(5).

## Plain HTTP

### Header privacy

**What.** `header anonymous` removes the fields that identify the client (cookies, forwarding fields, software versions), sends `User-Agent: Mozilla/5.0` and removes Set-Cookie from answers; `header remove`, `header set` and `response remove` name fields one by one. WebSocket upgrades keep working. **Why.** Plain HTTP from a guest network leaves without tracking data.

```titer-rules
listener guests proto http -> header anonymous
host intranet.example proto http -> header set X-Client=office header remove X-Debug
```

```titer-check
host news.example listener guests proto http => 1
host intranet.example proto http => 2
```

IDs: F-HEADERS, F-HEADERS-UPGRADE. More: handbook chapter 10.

### titer's own name and loops

**What.** titer adds `Via: 1.1 NAME` (`proxy_name`, default `titer-` and 8 random hex digits) where it rewrites HTTP; a request that comes back with its own name is answered 508 and logged as `loop`. **Why.** A chain of proxies that points back at itself ends at once instead of filling every connection slot.

```titer-conf
listen 192.168.1.10:3910 proxy
proxy_name gateway.example
```

IDs: F-SELF-VIA, F-SELF-STATS, F-PROXY-LOOP. More: ADMIN.md "titer's own name and loops".

### Elite listeners

**What.** The listen option `elite` sends rewritten plain HTTP requests without `Via`, `Forwarded`, `X-Forwarded-*`, `X-Real-IP` and the other fields that name a client or a proxy; cookies and User-Agent stay. **Why.** A server (or a proxy judge) sees neither the client's address nor that a proxy was used; loop detection through `via http://` chains keeps working.

```titer-conf
listen 192.168.1.10:3910 proxy elite
listen 192.168.1.10:1080 socks elite
```

IDs: F-ELITE. More: handbook chapter 10.

## Host lists and rule sources

### Host lists

**What.** `list NAME PATH [format auto|hosts|plain|filter]` loads a blocklist (about 50 bytes a name; `filter` is the domain-rule syntax of common ad-blocking filter lists, `adblock` its former name, still read); rules use it with `hostlist NAME`. By its format, an entry covers the name, the names below it, or both, by whole labels (a hosts line: the name only; `||NAME^`: both). Exception rules (`@@||NAME^`) lift names from the blocking lines of their own file; `$important` and `$badfilter` are read too. Unusable lines are skipped and counted. **Why.** Public blocklists of hundreds of thousands of names, without a rule per name.

```titer-list ads
0.0.0.0 ads.example
||tracker.example^
```

```titer-rules
hostlist ads -> deny reset
* -> allow
```

```titer-check
host ads.example => 1
host pixel.tracker.example => 1
host www.example => 2
```

IDs: F-LIST-MATCH, F-LIST-FORMATS, F-LIST-EXCEPTIONS, F-LIST-SCALE, F-LIST-RULES, F-LIST-RELOAD. More: handbook chapter 12.

### Redis and Riak

**What.** `rules` and `list` take `redis://` (a string or a set) and `riak://` (an object) as well as files. They are fetched every `source_interval`; a message on `redis_channel` reloads at once. When a source fails, the copy fetched last stays in use. Passwords never appear in messages. **Why.** One place updates the rules of a whole fleet.

```titer-rules
hostlist allowed -> allow
hostlist blocked -> deny reset
* -> allow
```

```titer-conf
listen 0.0.0.0:299 transparent
rules redis://:secret@10.0.0.30:6379/2/titer:rules
redis_channel titer-reload
list blocked riak://10.0.0.31:8098/types/default/buckets/lists/keys/blocked format filter
list allowed redis://:secret@10.0.0.30:6379/2/titer:allowed format plain
source_interval 1m
source_timeout 5s
```

The password of a Redis URL may come from a file instead of the URL: `redis://titer@10.0.0.30:6379/2/titer:rules?password_file=/etc/titer/redis.pw` (one line, mode 0600, titer's; read at the start and at every reload), so that titer.conf holds no secret.

IDs: F-SRC-URL, F-SRC-REDIS, F-REDIS-PWFILE, F-SRC-RIAK, F-SRC-PUSH, F-SRC-POLL, F-SRC-OUTAGE, F-SRC-SECRET. More: handbook chapter 12, "A fleet: rules and lists from Redis".

## Changes while running

### Reloads

**What.** A rule or list file written or renamed into place is used for new connections within about a second, also when it is a symbolic link whose target changes (a Kubernetes ConfigMap mount). SIGHUP or `titerctl reload` also reads titer.conf again (timeouts, limits, logs; the access log is opened again, for log rotation). A file with an error is logged and the rules in use stay. Connections already open keep their rules. **Why.** Rules change many times a day; no connection should notice.

IDs: F-RELOAD-FILE, F-RELOAD-LINK, F-RELOAD-BAD, F-RELOAD-SIGHUP, F-RELOAD-CONF, F-RELOAD-CONF-FIXED, F-RELOAD-CONF-BAD, F-RELOAD-ACCESS-LOG, F-RELOAD-INFLIGHT, F-RELOAD-LOAD. More: handbook chapter 13.

### Binary upgrade and drain

**What.** SIGUSR2 or `titerctl upgrade` starts the binary again, hands every listening socket to the new process and lets the old one finish its connections up to `drain_timeout` (30 s by default; then what is left is closed and the old process exits, the new one stays the systemd unit's main process) (`upgrade_timeout` bounds the start). A new listener is opened, a removed one closed; an upgrade that cannot complete changes nothing. `titerctl drain` stops accepting and exits when the open connections end. **Why.** A new version, or a changed listener, without a dropped connection.

```titer-conf
listen 0.0.0.0:299 transparent
upgrade_timeout 2m
drain_timeout 30m
pid_file /run/titer/titer.pid
```

Connection ids go on growing across an upgrade: the new process numbers from 2^24 above the old one's last id, so that the two never show the same id while the old one drains.

IDs: F-UPGRADE, F-UPGRADE-LISTEN, F-UPGRADE-FAIL, F-UPGRADE-SD, F-UPGRADE-USER, F-UPGRADE-IDS, F-UPGRADE-SUPERVISED, F-UPGRADE-ABSENT, F-DRAIN, F-DRAIN-TIMEOUT, F-PROXY-SHUTDOWN. More: ADMIN.md "Binary upgrade and configuration changes".

## Hardening

**What.** `user NAME` drops root after the sockets and files are open, keeping only the capabilities the configuration needs (CAP_NET_ADMIN for quic, `keep_client_ip` and `mark`, CAP_NET_RAW for `dev`). `seccomp yes|log` installs a system call filter in every thread; `landlock yes` restricts file access to the directories titer needs for its configuration. Reloads read files as the user. **Why.** titer reads untrusted bytes from the network; a defect should not reach the rest of the machine.

```titer-conf
listen 0.0.0.0:443 reverse
user titer
seccomp yes
landlock yes
```

IDs: F-USER, F-USER-CAPS, F-USER-RELOAD, F-SECCOMP, F-SECCOMP-RUN, F-LANDLOCK, F-LANDLOCK-UPGRADE. More: ADMIN.md "Running as an unprivileged user", "The system call filter", "The file system rules".

## systemd

**What.** `READY=1`, `STOPPING=1` and watchdog pings through `NOTIFY_SOCKET`; socket activation from `LISTEN_FDS` (checked against the `listen` lines, with the reason when they differ); a unit file in packaging/systemd that `systemd-analyze verify` accepts, and a template `titer@.service` for further instances (`titer@NAME` runs `/etc/titer/NAME.conf`). **Why.** Restarts and upgrades under the service manager without races.

The shipped units, with the binary path pointed at the freshly built titer, pass `systemd-analyze verify` without a message:

```sh doctest needs=systemd-analyze
d=$(mktemp -d)
sed "s#/usr/sbin/titer#$(command -v titer)#g" packaging/systemd/titer.service > "$d/titer.service"
sed "s#/usr/sbin/titer#$(command -v titer)#g" packaging/systemd/titer@.service > "$d/titer@.service"
cp packaging/systemd/titer.socket "$d/"
systemd-analyze verify --man=no "$d/titer.service" "$d/titer.socket" "$d/titer@test.service" 2>&1; rm -rf "$d"
```
```
```

IDs: F-SD-NOTIFY, F-SD-WATCHDOG, F-SD-SOCKET, F-SD-SOCKET-CHECK, F-SD-UNIT, F-SD-TEMPLATE. More: ADMIN.md "Running under systemd", DEPLOYMENT.md "Several instances".

### Packages

**What.** RPM (Fedora, RHEL, CentOS Stream), deb (Debian, Ubuntu) and apk (Alpine) packages with the full build, the systemd units or the OpenRC script, the system user, `/etc/titer/titer.conf` and `rules.conf` (an HTTP and a SOCKS proxy, SOCKS5, SOCKS 4 and 4a, on loopback, the control socket for `titerctl`, no metrics endpoint, nothing refused), a logrotate file and the documentation. An upgrade of the package hands over to the new binary by SIGUSR2 instead of restarting the service; under systemd a unit started from other unit files than those installed (a changed unit or drop-in, which systemd applies only at a start) is restarted instead. **Why.** Installation, upgrades and removal with the distribution's tools, without dropped connections.

The configuration the packages install is valid as shipped:

```sh doctest
titer -t -c packaging/etc/titer.conf | grep 'is valid'
```
```
titer: configuration packaging/etc/titer.conf is valid: 2 listener(s), 1 rule(s) from 1 file(s)
```

`make docker-test` builds each package in a clean container, checks it with lintian or rpmlint, and checks it installed under systemd or OpenRC (docs/INSTALL.md "Package tests").

A running systemd unit whose unit files changed since its start is restarted by the upgrade instead (packaging/test-unit-restart.sh, the units changed by a variant of the deb):

```
ok   +u1 (units unchanged): binary upgrade, the same invocation, a new main process
ok   +u2 (units changed): both units restarted, a new invocation
ok   +u2: the new main processes carry the unit's new Environment=
ok   +u3 with a refused titer.conf: titer.service not restarted, its process kept
```

IDs: F-PACKAGES, F-PKG-UNITRESTART. More: docs/INSTALL.md, the handbook's chapter 16 "A changed unit".

A package upgrade takes back the firewall an earlier release loaded for a listener on a port of 1024 or above, which the current release refuses (packaging/test-lowport-upgrade.sh, Debian 13 and Fedora 45, a real upgrade from the package of an earlier tree, titer killed with the redirect to :8443 loaded):

```
    | titer system: the firewall of /etc/titer/titer.conf sent connections to a port of 1024 or above that no running titer holds (tcp IPv4 the interface's address port 8443): taken back
ok   the upgrade reports the firewall of port 8443 taken back
ok   no redirect to :8443 remains in the ruleset
ok   the redirect to :299 stays
```

IDs: F-PKG-LOWPORT-UPGRADE. More: the handbook's chapter 15 "What the service changes on the machine".

### The configuration set

**What.** `/etc/titer/titer.conf` (the default configuration the service runs), `rules.conf`, and `/etc/titer/examples` with the example configurations whose features the package has, each a configuration file of the package; the static binaries carry the same set as `titer-VERSION-etc.tar.gz`. **Why.** Every setup of the examples is at hand on the machine, checked with the installed binary, and changes made to an example survive upgrades. The comments of these files state what each value is.

```sh
make -s list-examples FEATURES=forward
```
```
chain-hq.conf
chain-hq.rules
```

IDs: F-CONFIG-SET. More: docs/INSTALL.md "The example configurations".

### The package titer-monitoring

**What.** `titer-monitoring`, a deb, an RPM and an apk without architecture: the scrape configuration, alert rules and Grafana dashboard of packaging/monitoring for the distribution's Prometheus and Grafana, run as the services `titer-prometheus` and `titer-grafana` (user `titer-monitoring`, loopback only). Nothing starts at installation; `titer-monitoring enable` adds Prometheus's login to titer's `admin_users`, writes the password files and starts both, `disable` stops them, `status` shows the services and whether Prometheus scrapes titer. On Debian and Ubuntu `setup-repo` adds Grafana's APT repository (its key checked against a pinned fingerprint) and installs the missing `prometheus` and `grafana`. **Why.** Monitoring on request, from the distribution's packages and with edits kept by upgrades, instead of the Docker stack of a source tree.

```sh
titer-monitoring status
```
```
titer-prometheus  active   enabled  http://127.0.0.1:9095
titer-grafana     active   enabled  http://127.0.0.1:3000
titer target      up       127.0.0.1:9180
```

IDs: F-PKG-MONITORING. More: docs/INSTALL.md "titer-monitoring", titer-monitoring(8), handbook chapter 17.

### Container image

**What.** An image of under 1 MB with titer linked statically against musl and nothing else, running as uid 65532 without capabilities: an HTTP and a SOCKS5 proxy for logged-in clients (logins mounted at `/etc/titer/proxy_users`; without them titer does not start; SOCKS 4, which has no password, gets reply 91), rules that deny loopback and link-local destinations (`dst`), no admin endpoint (a proxy client could reach one on the container's loopback), `titerctl` through the control socket, titer's messages on stderr and the access log on stdout. **Why.** titer in Docker, Podman or Kubernetes with the smallest attack surface: no shell, no package manager, read-only file system.

The image's configuration, with a logins file in place of the mounted one, is valid:

```sh doctest
d=$(mktemp -d); echo 'alice:s3cret' > "$d/users"; chmod 600 "$d/users"
sed "s#^proxy_users .*#proxy_users $d/users#" packaging/container/titer.conf > "$d/titer.conf"
cp packaging/container/rules.conf "$d/"
titer -t -c "$d/titer.conf" | sed "s#$d/##" | grep 'is valid'; rm -rf "$d"
```
```
titer: configuration titer.conf is valid: 2 listener(s), 2 rule(s) from 1 file(s)
```

`make container-test` builds the image and runs it read-only without capabilities (docs/INSTALL.md "Package tests").

IDs: F-CONTAINER. More: docs/INSTALL.md "Container image".

### Static binaries

**What.** titer linked statically against musl for x86_64, aarch64, armv7, mipsel and mips (big-endian): one file of 580 to 760 KB (stripped) with every feature of the `full` set and the licence texts (`titer --licences`), no C library or loader needed on the target. The armv7 binary uses no floating-point instructions (soft float), the mips ones are built for MIPS32r2 (24Kc). **Why.** titer on a system without a package (an old distribution, a router firmware other than OpenWrt, a board image): one file copied to the machine.

`make cross` builds them and runs `titer -V`, `titer -t`, the feature test and the unit tests of the features built under qemu-user (docs/DEVELOPER.md "Cross builds"); packaging/board-smoke.sh runs a binary on a real board.

IDs: F-CROSS. More: docs/INSTALL.md "Static binaries".

### OpenWrt packages

**What.** A package feed (packaging/openwrt) for the OpenWrt SDK and buildroot with three variants of one source, built for size: `titer` (the `full` features), `titer-forward` (the HTTP proxy preset) and `titer-mini` (`FEATURES=minimal`). A procd script starts titer as root, titer drops to the user `titer` once its sockets are open; procd respawns it; a reload checks the configuration and sends SIGHUP. `/etc/config/titer` (UCI) turns on an nftables redirect of the LAN's ports 80 and 443 to the transparent listener. **Why.** titer on the router itself, for every client of the network without settings on the clients, with OpenWrt's own tools (opkg or apk, `/etc/init.d`, `uci`).

The configuration of each variant is valid (here with the full build, the user line left out on a machine without the user `titer`):

```sh doctest
d=$(mktemp -d); cp packaging/openwrt/net/titer/files/rules.conf "$d/"
for v in titer titer-forward titer-mini; do
  grep -v '^user ' "packaging/openwrt/net/titer/files/$v.conf" > "$d/titer.conf"; titer -t -c "$d/titer.conf" | sed "s#$d/##" | grep 'is valid'
done; rm -rf "$d"
```
```
titer: configuration titer.conf is valid: 4 listener(s), 1 rule(s) from 1 file(s)
titer: configuration titer.conf is valid: 3 listener(s), 1 rule(s) from 1 file(s)
titer: configuration titer.conf is valid: 2 listener(s), 1 rule(s) from 1 file(s)
```

`make openwrt-test` installs the packages in OpenWrt 24.10 and 25.12 booted in qemu (docs/INSTALL.md "Package tests"), the last time from a signed feed of them (packaging/openwrt-feed.sh: the opkg index signed with usign, the apk index signed, each signature checked against the public keys of packaging/openwrt).

The releases of the public repository carry the packages of every SDK with that signed feed, so a router installs titer with opkg or apk from the download address of a release after installing the feed's key (docs/INSTALL.md "OpenWrt", "The package feed").

IDs: F-OPENWRT, F-OPENWRT-FEED. More: docs/INSTALL.md "OpenWrt".

### Licence

**What.** titer is free software under the GNU Affero General Public License, version 3 only (LICENSE). THIRD-PARTY-NOTICES lists the third-party components of the binaries and the handbook with their licence texts. `titer --licences` prints both from texts built into the binary; every package, the image and the static release carry both files. **Why.** A binary on its own, a package or an image each carries its licence and the notices the licences of its components require.

```sh
titer --licences | less
```

IDs: F-LICENCES. More: docs/INSTALL.md "Licence", docs/DEVELOPER.md "Licence", titer(8).

### Stripped binaries

**What.** The installed binaries of every format (deb, RPM, apk, OpenWrt, the image, the static release) carry no symbol table and no debug information. The deb and the RPM come with debug packages (`titer-dbgsym`; `titer-debuginfo` and `titer-debugsource`) that hold it, found by the build ID. **Why.** The installed binary stays small; a crash can still be read with the debug package of the same build, as the distributions' packaging rules ask.

IDs: F-STRIPPED, F-DEBUGPKG. More: docs/INSTALL.md "Licence", "Debug packages".

## Logs

**What.** One access-log line per connection (and per answered DNS query with `dns_access_log`), as text or JSON, to a file (directories created 0750, file 0640) or to syslog (daemon.info, one datagram per line); `error_log stderr|syslog` and `log_level` for titer's own messages. **Why.** Every decision can be traced back: listener, client, destination, host, rule, result, bytes, time.

```titer-conf
listen 0.0.0.0:299 transparent
access_log /var/log/titer/access.log json
error_log syslog
log_level info
```

IDs: F-PROXY-ACCESSLOG, F-LOG-FILE, F-LOG-SYSLOG, F-LOG-ERRORLOG, F-DNS-LOG. More: MONITORING.md "Access log".

### Client addresses in titer's records

**What.** `client_address full|truncate|hash` decides how logs, events, accounting and `titerctl conns` name a client; `account_clients no` keeps per-host totals only. **Why.** Records that are useful without holding personal data.

```titer-conf
listen 0.0.0.0:299 transparent
client_address truncate 24 48
account_clients no
```

IDs: F-PRIV-CLIENT, F-PRIV-ACCOUNT. More: MONITORING.md "Client addresses in titer's own records".

### Record formats, logins and their metrics

**What.** `access_log_format FIELD...` and `events_format FIELD...` choose the fields of the access log and of deny events and their order: the connection id, the client (whole, address, port), destination, host, protocol, rule, result, bytes, duration, the proxy login, the ClientHello's ALPN, JA4, TLS version and ECH flag. `log_user full|hash|none` names a proxy login in every record and metric as it is, as a keyed hash or not at all; only a login that succeeded is ever written. Every count the access log carries is also on `/metrics`: connections by result and by duration, per login, and on the Grafana dashboard. **Why.** What is recorded about people is chosen, not fixed; and what the logs count can be graphed and alerted on.

```titer-conf
listen 0.0.0.0:3129 transparent name=lan
access_log /var/log/titer/access.log json
access_log_format time conn client_ip user host proto tls ja4 rule result up down ms
log_user hash
client_address truncate 24 48
```

IDs: F-LOGFMT, F-LOG-METRICS. More: MONITORING.md "Access log", "/metrics", titer.conf(5) `access_log_format`, `events_format`, `log_user`.

## Monitoring and accounting

**What.** `admin ADDRESS:PORT` serves `GET /metrics` (Prometheus) and `GET /stats` (JSON), read-only, with its own limits and optional Basic logins (`admin_users`). Accounting counts connections, denials and bytes per host and per client (`account_max`), optionally pushed to Redis (`account_redis`). `events` sends each denied connection as JSON to Redis, a unix socket or an HTTP endpoint. **Why.** Dashboards and alerts from what titer decided, without parsing logs.

```titer-conf
listen 0.0.0.0:299 transparent
admin 127.0.0.1:9180
admin_users /etc/titer/admin.users
account_max 100000
account_redis redis://10.0.0.30/3/titer:account
account_interval 30s
events http://10.0.0.32:8080/titer/events
```

IDs: F-ADMIN, F-ADMIN-LOGIN, F-ADMIN-LIMITS, F-METRICS, F-ACCOUNT, F-ACCOUNT-REDIS, F-EVENTS, F-SELF-STATS, F-STATS-DOC, F-MON-FILES, F-DASHBOARD. More: MONITORING.md (every metric and every `/stats` key, alerts, Prometheus and Grafana).

## Control

**What.** `titerctl` (titer called by that name, or `titer ctl`) talks to the `admin_socket`: stats, metrics, top, conns, kill, reload, drain, upgrade, and rules added at run time ahead of all others (`rules add/del/show`). Only root and titer's user are answered; changes are logged with the caller's uid and pid. **Why.** Block a domain now, or close one connection, without editing files.

The block below starts a titer on a free local port, adds a rule, lists the rules in use and drains:

```sh doctest
d=$(mktemp -d); cd "$d"
port=$(python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')
printf 'host .ads.example -> deny\n* -> allow\n' > rules.conf
printf 'listen 127.0.0.1:%s transparent\nadmin_socket ctl.sock\nrules rules.conf\naccess_log off\n' "$port" > titer.conf
ln -s "$(command -v titer)" titerctl
titer -c titer.conf 2>err & pid=$!
for i in $(seq 100); do [ -S ctl.sock ] && break; sleep 0.05; done
./titerctl -c titer.conf rules add 'host .tracker.example -> deny'
./titerctl -c titer.conf rules show
./titerctl -c titer.conf drain
wait $pid; echo "exit $?"
cd /; rm -rf "$d"
```
```
rule added
1 titerctl:1: host .tracker.example -> deny
2 rules.conf:1: host .ads.example -> deny
3 rules.conf:2: * -> allow
draining
exit 0
```

IDs: F-CTL, F-CTL-RULES, F-CTL-LISTS, F-CTL-QUIC, F-DRAIN. More: titerctl(8), ADMIN.md "Control with titerctl", MONITORING.md "titerctl stats, top and conns".

## Building

**What.** Build-time features (`make FEATURES=...`, presets `minimal` and `forward`, `SMALL=1` for size); `titer -V` lists them, and configuration words of a feature left out are refused by name. **Why.** A router with little flash takes only what it uses.

```sh doctest
titer -V | head -1
```
```
titer 1.1.1
```

IDs: F-FEATURES. More: handbook chapter 2, DEVELOPER.md.

### Continuous integration and releases

**What.** The repository on github.com builds and tests every push and pull request on five distributions with gcc and clang, publishes the packages of the newest commit of `main` as the pre-release "latest build", and makes a release from a tag `vX.Y.Z`: the source tarball (reproducible with `SOURCE_DATE_EPOCH`), the source RPM, the deb, rpm and apk packages for x86-64 and arm64 with their debug packages, `SHA256SUMS` with a detached OpenPGP signature, an SPDX document and build provenance attestations. A tag that is not the version of the tree builds nothing. **Why.** A downloaded file can be traced to the commit and the workflow that built it, and a release cannot be made from a tree whose files disagree on the version.

IDs: F-CI, F-RELEASE, F-DIST-REPRO. More: DEVELOPER.md "Continuous integration and releases".

**What.** The handbook (docs/HANDBOOK.md, the chapters of docs/handbook): task chapters with fixed parts, each block tested as written (configuration and rules by tests/doctest.py, shell blocks in the namespace lab with their documented output), and a diagram in every task chapter. doccheck checks the chapters' structure, links, anchors and alt text, and that every directive, rule word, metric, titerctl command and limit is covered. tests/synopsis_check.py holds the synopses of the man page and of the tables to the parser of the built titer, tests/lists_check.py the numbered lists, the counts stated before tables and lists, and the form of the Markdown files (one paragraph, one line). **Why.** A setup copied from the handbook works as shown.

IDs: F-HANDBOOK, F-EXAMPLES, F-DOC-SYNOPSIS. More: DEVELOPER.md "The handbook", TESTING.md.

## Relay core

**What.** The bytes are relayed unchanged both ways; end of stream is passed on in each direction; protocols in which the server speaks first work; a slow receiver slows the sender instead of losing data; waiting connections cost no CPU; 2000 concurrent connections over IPv4 and IPv6 leak no descriptor. Each worker reuses the empty pipes of closed connections (never one that may still hold bytes) and connects upstream from its own share of the local port range, falling back to the whole range when its share is used up. **Why.** A router that decides well but relays badly is no use.

IDs: F-PROXY-INTEGRITY, F-PROXY-HALFCLOSE, F-PROXY-SERVERFIRST, F-PROXY-BACKPRESSURE, F-PROXY-CPU, F-PROXY-CONCURRENCY, F-RELAY-RESOURCES. More: ARCHITECTURE.md, BENCHMARKS.md.
