# 22. Rule grammar

<!-- handbook: part V, kind reference -->

This chapter covers the grammar of rules, every condition and action word and the facts of `--match`.

## What it lists

The grammar of a rules file (below, in EBNF: `{ }` repeats, `[ ]` is optional, `|` separates choices, quoted words are written as they stand), every condition and action word with its full description, the rule sources and loops, the facts `titer --match` takes, and a table of every word with a rule of the task chapters that uses it. Chapter 11 explains the model (order, first match, `default`, what each client sees for a denial).

```ebnf
rules-file    = { [ rule ] [ "#" comment ] newline } ;
rule          = conditions "->" actions ;
conditions    = "*" | condition { condition } ;
condition     = "host" pattern { "," pattern }          (* a name, *.name, .name or * *)
              | "hostlist" name { "," name } | "nohost"
              | "client" cidr { "," cidr } | "dst" cidr { "," cidr }
              | "udp_port" number
              | "listener" name { "," name }
              | "proto" protocol { "," protocol }
              | "alpn" word { "," word } | "ja4" pattern
              | "connect_mismatch" yes-no | "ech" yes-no
              | ( "tls_min" | "tls_max" ) tls-version
              | "time" days hh-mm "-" hh-mm ;
protocol      = "tls" | "http" | "quic" | "udp" ;
yes-no        = "yes" | "no" ;
tls-version   = "1.0" | "1.1" | "1.2" | "1.3" ;
days          = "*" | day [ "-" day ] { "," day [ "-" day ] } ;      (* "*": every day *)
day           = "mon" | "tue" | "wed" | "thu" | "fri" | "sat" | "sun" ;
actions       = action { action } ;
action        = "allow"
              | "deny" [ "close" | "reset" | "alert" ]
              | "bind" ( address | "classifier" ) | "dev" interface | "mark" number
              | "upstream" host-port [ "@" weight ] { "," host-port [ "@" weight ] }
              | "lb" ( "rr" | "weighted" | "hash" | "leastconn" )
              | "via" url | "proxy_protocol" ( "v1" | "v2" )
              | "ratelimit" rate [ "per" ( "conn" | "client" | "rule" ) ]
              | "header" ( "anonymous" | "remove" field { "," field } | "set" field "=" value )
              | "response" "remove" field { "," field }
              | "log" ;
```

Lists are comma-separated without spaces, at most 16 items; a condition word appears once per rule; the words of a rule are separated by spaces; `pattern` of `host` is a host pattern, of `ja4` a JA4 fingerprint with `*`. What each word means is in the entries; which combinations are refused (`hostlist` with `host`, `deny` with other actions ...) is said at the word.

## How it is made

The entries are those of the manual pages: the conditions, actions, sources and loops from the RULES, SOURCES and LOOPS sections of man/titer.conf.5, the facts of `--match` from man/titer.8, and the table of words from the rule parser src/rules.c (every word it compares) with the first rule of a task chapter that uses each word. tests/doccheck.py holds the manual page to the parser (every word the code accepts is documented there), and tests/synopsis_check.py holds every synopsis to `titer -t`.

## Entries

A rule file holds one rule per line:

CONDITIONS -&gt; ACTIONS

For every connection the rules are tried in file order and the first rule whose conditions all hold decides. If none does, the default directive decides. \* alone as the condition matches every connection. Lists are comma-separated without spaces, at most 16 items.

### Conditions

`host PATTERN[,...]`

The hostname the client announced (TLS SNI, HTTP Host). Patterns: example.com matches only that name; \*.example.com matches names below it but not example.com itself; .example.com matches example.com and every name below it; \* matches any connection that announced a usable hostname. Matching is by whole labels: .example.com does not match notexample.com. Patterns are compared lower-case without a trailing dot.

`hostlist NAME[,...]`

The hostname is in one of these host lists (see list). A connection without a usable hostname never matches. Cannot be combined with host or nohost in one rule.

`nohost`

The client announced no usable hostname.

`client CIDR[,...]`

The client address is inside one of the networks (10.0.0.0/8, 2001:db8::/32, or a single address). Host bits must be zero. IPv4 networks also match IPv4-mapped IPv6 clients.

`udp_port PORT`

With proto udp, the original destination port (1 to 65535) of a datagram redirected to a quic listener. A datagram sent to the listener itself or through SOCKS does not match. A rule with udp\_port and no proto, or a proto other than udp alone, is refused: it would match QUIC flows as well, or nothing.

`dst CIDR[,...]`

The destination address is inside one of the networks (written as for client), for example dst 127.0.0.0/8,::1/128,169.254.0.0/16 -&gt; deny so that a proxy's clients reach nothing on titer's machine, its link-local neighbours or a cloud metadata service. The destination address is where the connection was sent (transparent and tproxy listeners, a quic listener's flows to other addresses), the address a proxy or SOCKS5 client asked for, or, when the client asked for a name (proxy, socks, the name of an sni listener, and that of a quic flow sent to titer's own address), that name's address: titer looks the name up when the rules reach the first rule with dst whose other conditions hold, and decides with the first address it gets (a name decided by an earlier rule is not looked up). Of the name's other addresses, which a connection tries in turn when one does not answer, only those that the rules decide the same way are tried. The tunnel of a CONNECT (or SOCKS5 request) that its first bytes decide is decided with the address that the connection made for the request reached, and of the other addresses only those that the rules decide the same way with those bytes are tried. A rule that sends the connection to an upstream or a via proxy is decided by that address too, but the connection goes on as without the lookup (the proxy resolves the name itself), and when the upstream or the proxy cannot be reached none of the name's addresses is tried directly: the connection ends. With no destination address (reverse and dns listeners, plain UDP sent to titer's own address, a name that cannot be resolved) a rule with dst does not match; a connection that the rules then send to that name directly ends as resolve-failed (or resolve-timeout), without a second lookup: titer connects only to addresses the rules have decided.

`listener NAME[,...]`

The connection arrived on (or the DNS query came to) a listener with this name=. Only rules with this condition decide the queries of a dns listener.

`proto tls|http|quic|udp[,...]`

The protocol detected on the connection; udp for a destination of a SOCKS5 UDP association. A rule with only proto udp cannot have upstream, via, proxy\_protocol, ratelimit, header or bind classifier.

`alpn PROTOCOL[,...]`

The client offered one of these ALPN protocols (exact, case-sensitive), e.g. h2, http/1.1, acme-tls/1.

`ja4 PATTERN`

The JA4 fingerprint of the client matches the shell-style pattern (\*, ?, \[...\]).

`connect_mismatch yes|no`

The name the client sent does not belong to where it connects (domain fronting). On a proxy or socks listener, where the client asked for a host name with CONNECT: the TLS hello inside the tunnel names another host. Where the destination is an address the client chose (a CONNECT to an address, every connection of a transparent or tproxy listener, and every flow of a quic listener not sent to titer's own address): the name the client sent (TLS SNI, or the HTTP Host) is looked up with titer's resolver (A and AAAA records), and the destination address is none of its addresses (an IPv4 address and its IPv4-mapped IPv6 form count as the same); a lookup that fails or takes longer than connect\_timeout counts as a mismatch too, and the error log tells which of the two it was. The lookup is made only when the matching reaches a rule with connect\_mismatch whose other conditions hold; rules that never test it make none. A connection without a name never counts as a mismatch. Names whose answers differ from one resolver to the next (content delivery networks) can count as a mismatch when the client's resolver gave another address than titer's: the condition is meant for allow-lists, such as host .partner.example connect\_mismatch yes -&gt; deny before host .partner.example -&gt; allow.

`ech yes|no`

The ClientHello does (not) carry an Encrypted Client Hello extension. Browsers send one even when not using ECH, so ech yes also matches them.

`tls_min, tls_max 1.0|1.1|1.2|1.3`

The highest TLS version the client offered is at least / at most this. Connections that are not TLS never match these conditions.

`time DAYS HH:MM-HH:MM`

Local time is inside the window on one of the days. DAYS is \*, a day (mon ... sun), a range (mon-fri, sat-mon wraps over the week end) or a list (tue,thu). The window includes its start and excludes its end; 24:00 is allowed as an end. A window whose end is before its start runs past midnight and belongs to the day it starts on: fri 22:00-06:00 matches Friday 22:00 to Saturday 05:59.

### Actions

`allow`

Let the connection through (also the default when no verdict is given).

`deny [close|reset|alert]`

Refuse the connection. Alone, deny answers a plain HTTP request with the 403 page of deny\_page (the built-in one without it), a TLS ClientHello with a fatal TLS alert access\_denied (Firefox shows SSL\_ERROR\_ACCESS\_DENIED\_ALERT, Chrome ERR\_SSL\_PROTOCOL\_ERROR, instead of an error about a connection cut short) and closes any other connection; a QUIC flow is dropped. close closes the connection without an answer (a proxy listener's absolute-form request still gets the 403 page), reset sends a TCP reset, alert sends the TLS alert to anything but plain HTTP, which gets the 403 page. A proxy or socks listener's CONNECT that a rule denies on the name asked for gets 403 (SOCKS: reply 2, SOCKS 4: 91) before any tunnel, also with deny close; deny reset resets it; with deny alert it gets 200 and the alert comes inside the tunnel, whatever its first bytes are. deny cannot be combined with the routing actions below.

`bind IP|classifier`

Connect to the destination from this local address. bind classifier asks the classifier (see classifier) for the address, by the connection's host name; a connection without a host name, an answer of 0.0.0.0 or ::, an address of the other family, or no answer within classifier\_timeout uses the default route.

`dev IFNAME`

Connect through this network interface (needs a route over it). On Linux the socket is bound to the interface (SO\_BINDTODEVICE, which needs CAP\_NET\_RAW). On FreeBSD, which has no such binding, the connection takes the routing table (FIB) of the interface (ifconfig IFNAME fib N, SO\_SETFIB), and the route of that table to the destination must leave through the interface; the source address is the one the system chooses for that route, an address of the interface, unless bind, the listener or keep\_client\_ip sets one. The connection fails (connect-failed, with the reason in titer's log) when the interface does not exist, is down, has no address of the destination's family, or when its table has no route to the destination or routes it through another interface; interfaces are looked up at each connection, so one that appears later is used then. On OpenBSD, which has no such binding either, the connection takes the routing table of the interface's rdomain (ifconfig IFNAME rdomain N, SO\_RTABLE, rdomain(4)), and the route of that table to the destination must leave through the interface, with the same source address and the same failures as on FreeBSD. A titer in routing table 0 may use the table of any rdomain; one started in another table (rc.conf.local titer\_rtable) only its own, and a dev of another rdomain then fails the connection with the reason. With seccomp the pledge keeps the promises route and wroute only when the rules titer starts with use a dev (the routing socket that reads the route is opened before the pledge, which allows no new one), so a reload that brings the first one is refused with the reason. On FreeBSD and OpenBSD dev and mark both choose the routing table, and a rule with both is refused.

`mark N`

On Linux the outgoing connection gets this firewall mark (decimal or 0x hex, up to 0xffffffff), for ip rule fwmark policy routing. On FreeBSD N is the routing table (FIB) of the connection (SO\_SETFIB, setfib(1)), 0 to net.fibs - 1. On OpenBSD N is the routing table of the connection (SO\_RTABLE, route -T, rdomain(4)), 0 to 255, and the table must exist; with seccomp the pledge keeps the promise wroute only when the rules titer starts with use a mark, so a reload that brings the first one is refused with the reason. A number the system does not have is refused when the rules are read.

`upstream HOST:PORT[@WEIGHT][, ...]`

Connect here instead of the original destination. IPv6 addresses in brackets. A HOST that is a name is resolved for every connection (its addresses tried in turn, then the next upstream of the list; a lookup counts towards connect\_timeout); with via it goes to the proxy as it is. Health checks, up/down state and leastconn counts apply to upstreams given as addresses only. A reverse listener needs it: a connection there that matches no rule with an upstream is closed.

`lb rr|weighted|hash|leastconn`

How to choose among several upstreams (default rr):

- **rr**: in turn, in the order given.

- **weighted**: by @WEIGHT (1-1000): in every run of (sum of the weights) connections each upstream gets exactly its weight, spread out rather than in blocks (smooth weighted round robin).

- **hash**: by the client address (after a PROXY header, the client it names): the same client always gets the same upstream. When an upstream goes down only its clients move, and they come back when it is up again (rendezvous hashing).

- **leastconn**: the upstream with the fewest open connections through titer; ties are taken in turn.

Upstreams that are down (see health\_check) are skipped; when every untried upstream is down, they are tried anyway. A connection whose attempt fails (refused, unreachable, connect\_timeout, or the via proxy refused) moves on to the next upstream the policy gives, before any of the client's data is sent, until every upstream of the list was tried once. Up/down state is kept per upstream address and shared by all rules that name it. Lists with via have no up/down state (the proxy may reach an upstream titer cannot): no checks, failures through the proxy do not count, and down upstreams are still used; open connections are counted for leastconn.

`via URL`

Connect through a proxy: socks5://HOST:PORT (RFC 1928, no authentication) or http://HOST:PORT (HTTP CONNECT). The proxy is asked for the client's host name (SNI or Host) and the original port, so that it resolves the name itself; for connections without a host name, and for rules with an upstream, it is asked for the upstream (by name, when it is given as one). A proxy HOST that is a name is resolved by titer once per connection (its first address). Any 2xx answer to CONNECT is success. bind, dev and mark apply to the connection to the proxy; a PROXY protocol header goes through the tunnel to the destination.

`proxy_protocol v1|v2`

Send a PROXY protocol header with the client address and the address the client connected to, before the client's data. Addresses of different families are sent as UNKNOWN (v1) or UNSPEC (v2).

`ratelimit RATE [per conn|client|rule]`

Limit the bandwidth of each connection (default), of all connections of one client that match this rule, or of all connections matching this rule. The limit applies to each direction separately. A connection may run ahead by 0.1 s of traffic (at least 16 KiB), so short transfers are not slowed down; over longer times the rate is kept exactly.

`header anonymous`, `header remove NAME[,...]`, `header set NAME=VALUE`, `response remove NAME[,...]`

Header privacy for plain HTTP (connections with proto http; other protocols pass unchanged). The request head is rewritten before it is sent to the destination, the response head before the client sees it. header remove leaves out request fields (case does not matter; a NAME ending in \* is a prefix, e.g. X-Forwarded-\*); header set replaces a request field with VALUE (at most 255 bytes, printable; a space is written %20, any byte as %XX); response remove leaves out response fields, e.g. Server, Set-Cookie, X-Powered-By. header anonymous removes From, Referer, Cookie, Via, Forwarded, X-Forwarded-\*, X-Real-IP, Client-IP, True-Client-IP, X-Client-IP, X-Cluster-Client-IP, X-Originating-IP and CF-Connecting-IP, sets User-Agent to Mozilla/5.0 (unless the rule sets its own) and removes Set-Cookie from responses. Host, Content-Length and Transfer-Encoding are never changed. The rewritten request gets titer's own Via: 1.1 NAME (proxy\_name) unless the rule removes or sets Via (the preset does: then no Via at all); a request whose Via already names this titer is answered 508. The words may be repeated and combined, up to 32 names per direction and 8 header set.

Such a connection carries one request: both heads get Connection: close, the hop-by-hop fields (Connection and the fields it names, Keep-Alive, Proxy-Connection, Upgrade, TE) are left out, and the request body is passed on up to its end (Content-Length, or chunked coding up to the last chunk and its trailer); anything the client sends after it (a pipelined request) is read and dropped, never sent unrewritten. A request whose end is not clear (Content-Length and Transfer-Encoding, two Content-Length fields, a coding other than chunked, a malformed chunk) is answered with 400, or closed if the relay had begun (bad-request). Interim responses (100 Continue, 103) are rewritten too. An answer from the destination that is not a valid HTTP response head within hello\_max bytes closes the connection (bad-response). A protocol upgrade (WebSocket: GET over HTTP/1.1 without a body, Upgrade named by Connection) keeps Upgrade and gets Connection: upgrade; the client is not read until the answer. After a 101 answer (rewritten too, Upgrade kept) the bytes pass unchanged both ways; any other answer closes as above. A 101 that was not asked for closes the connection (bad-response). header remove upgrade refuses upgrades. Not with deny, nor for proto udp.

`log`

Log each decision of this rule at info level, whatever log\_level says: for a TCP connection the listener, the client, the host name, the protocol, the rule (position and file:line) and allowed or denied; for a dns query, a quic flow and a SOCKS UDP destination the lines described with those listeners. The access log is written for every connection either way.

### Sources

rules and list also read from the network:

`redis://[[USER]:PASSWORD@|USER@]HOST[:PORT][/DB]/KEY[?password_file=PATH]`

Redis (port 6379 by default). Redis: rules reads the string KEY (GET), list reads the set KEY (SMEMBERS, one entry per member, in the list's format). Redis keeps no empty set: a set whose last member was removed, and a key that was deleted, are an empty list (as an empty file is), which matches nothing; a key of another type is an error, as are a missing file and a missing Riak object (404), and the list in use stays. DB is selected with SELECT. Keys: letters, digits and : . \_ - / { }.

The password of a Redis URL is written in it (USER:PASSWORD@ or :PASSWORD@, sent as AUTH USER PASSWORD or AUTH PASSWORD), or read from a file with the query parameter password\_file=PATH after the key, with USER@ or no user before the host (a password in the URL and password\_file together are refused, as is USER@ without either). An inline password may contain @ characters. The final @ before the path separates the credentials from the host. A malformed URL with an @ is not shown in the messages of titer -t, of the reload log and of titerctl reload, and neither is the host, the port, the database or the query parameter that is wrong when the URL holds an @ where no credentials end (a password that holds a /, or an http:// URL, which takes no credentials): the message says (not shown) in its place, since such an @ may belong to a password. A URL without an @ is quoted as it is. This form serves every Redis URL of titer.conf (these sources, proxy\_users, proxy\_user\_features, events and account\_redis), and keeps the password out of titer.conf and of what shows titer.conf. PATH is absolute (letters, digits and / . \_ - + , only); the file holds the password on one line of 1-127 bytes (a line break at its end, LF or CRLF, is taken off; a second line, an empty file or a longer one is refused). It must be a regular file (not a link) of root or titer's user, readable by its owner only (mode 0600 or stricter) (no other user may read a password); titer as root without user trusts only root's files. It is read at the start, by titer -t and at every reload, before any source is fetched: a reload with a changed password uses it for every connection made after it (the connections already logged in stay); a file that cannot be read, or is open to others, makes the reload fail with its name, and the configuration in use stays. The URL with password\_file may name the same file several times; at most 16 files, and at most 64 URLs with a password\_file that differ in scheme, user, host, port or file. The password is never logged or shown (the messages name the file). A titer that runs as its own user (user, or the packaged service) reads the file at a reload as that user, so the file belongs to that user (a file of root's is read at the start only while titer is still root); with landlock a reload reads it only in a directory a password file of the start was in, as for every file read again. Once titer has read a configuration with a dns listener, the host name of a URL with a password\_file is not looked up through titer's own dns listener (whose rules choose its answers): it is looked up in /etc/hosts, then by asking the servers of dns\_upstream of the titer.conf read last from disk directly, or else the nameserver lines of /etc/resolv.conf that are no address of this machine (a loopback address, such as a local stub resolver, included); when none is left the fetch fails (HOST: a URL with a password\_file is not resolved through titer's own dns listener, and resolv.conf names no other server), and dns\_upstream or an address in the URL is needed. A URL without a password\_file, and a host given as an address, are not concerned.

`riak://HOST[:PORT]/BUCKET/KEY, riak://HOST[:PORT]/types/TYPE/buckets/BUCKET/keys/KEY`

The body of a Riak object over Riak's HTTP API (port 8098 by default), asked with the ETag of the copy titer has, so an unchanged object costs a 304 answer. An object with siblings is an error. A path of any other form, such as one with segments after KEY, is refused (by titer -t, at the start and at a reload, until it is corrected: titer fetches no other object than the one written), as is an object larger than the limit of its use (256 MiB; for logins 256 bytes a user of proxy\_users\_max, at least 1 MiB), whether Riak sends its Content-Length or ends the body with the connection. An IPv6 address in the URL (riak://\[::1\]:8098/...) goes in brackets in the Host header of the request, as in the URL (RFC 9110). riak:// carries no login: a user, a password or a query in it is refused (Riak takes logins over HTTPS only; Riak with security on answers plain HTTP with 426, reported as such).

HOST is an IPv4 address, \[IPv6\] or a name. Every source\_interval titer fetches each network source again and rebuilds the rules if one changed; a message on redis\_channel does it at once. If a source cannot be fetched at start, titer does not start; later, titer logs a warning and uses the copy it fetched last. Messages name a source by its URL without the credentials. Network sources are not watched like files; SIGHUP fetches them all.

### Loops

titer never connects to one of its own listening sockets: a port of a listener (a dns listener's TCP port too), of the admin endpoint, on any address of this machine (loopback in every spelling, IPv4-mapped IPv6 included, and the addresses of its interfaces). Such a connection (a client connecting to a transparent or tproxy port directly, an upstream that points back at titer, a proxy or socks client asking for titer's own admin endpoint, by plain request or CONNECT) is refused and logged as loop: otherwise every client of a proxy listener would reach the endpoints from titer's own address, past their address checks, limits and login backoff. A socks UDP datagram and a quic flow addressed to a dns or quic listener of titer's are refused the same way. The rules decide first: a destination a rule denies (deny, deny close) ends as denied without any connection; the check applies to what the rules let through. Other local destinations (a database on the loopback) are not refused by this: a dst rule keeps clients off them. A dns\_upstream that is titer's own dns listener is an error, and one taken from /etc/resolv.conf that is titer is left out.

### The facts of the match option

As titer(8) gives them:

`-m, --match facts`

Load the configuration and print the rule that would decide a connection with these facts, as

rule N (file:line): actions

or no rule matched: default allow\|deny when none does. For the listener fact naming a dns listener only the rules that name that listener decide; when none matches, the answer is no rule of dns listener NAME matched: forwarded to dns\_upstream. No traffic is involved. Facts are written like rule conditions: host NAME, client IP, dst IP, listener NAME, proto tls\|http\|quic\|udp, alpn P1,P2, ja4 FINGERPRINT, ech yes\|no, connect\_mismatch yes\|no, tls 1.0\|1.1\|1.2\|1.3, time DAY HH:MM. Facts left out: no hostname, client 192.0.2.1, no destination address (rules with dst do not match; a name is not looked up), no listener, proto tls, no ALPN, no JA4, ech no, connect\_mismatch no, TLS 1.3 (none for proto http), current local time. Example:

titer -m "host www.example.com client 10.0.0.5 time wed 10:00"

### Every word

Every word the rule parser (src/rules.c) takes, with the shortest whole rule of the task chapters that has it as a word (not as a value: `client` as a condition, not the `per client` of ratelimit; a word that only follows another, such as `close`, `rr` or a day name, where it follows that word), or without one the synopsis of titer.conf(5):

| word | as used | where |
|---|---|---|
| `alert` | `tls_max 1.1 -> deny alert` | [chapter 11](11-rule-model.md) |
| `allow` | `* -> allow` | [chapter 3](03-first-proxy.md) |
| `alpn` | `alpn acme-tls/1 -> allow log` | [chapter 11](11-rule-model.md) |
| `anonymous` | `listener guest proto http -> header anonymous header remove upgrade response remove Server,X-Powered-By` | [chapter 10](10-elite-chains.md) |
| `bind` | `host api.partner.example -> bind 100.64.0.2` | [chapter 14](14-routing.md) |
| `classifier` | `host ifconfig.me -> bind classifier` | [chapter 14](14-routing.md) |
| `client` | `client 192.168.2.0/24 host .tiktok.com -> deny` | [chapter 11](11-rule-model.md) |
| `close` | `listener https,web,behind-lb -> deny close` | [chapter 8](08-sni-reverse.md) |
| `conn` | `client 192.168.60.0/24 -> ratelimit 1MB per conn` | [chapter 14](14-routing.md) |
| `connect_mismatch` | `connect_mismatch yes -> deny` | [chapter 4](04-http-proxy.md) |
| `deny` | `nohost -> deny` | [chapter 11](11-rule-model.md) |
| `dev` | `host git.corp.example -> dev wan2` | [chapter 14](14-routing.md) |
| `dst` | `dst 127.0.0.0/8,::1/128,169.254.0.0/16,fe80::/10 -> deny` | [chapter 3](03-first-proxy.md) |
| `ech` | `proto quic ech yes -> deny` | [chapter 11](11-rule-model.md) |
| `fri` | `time mon-fri 22:00-06:00 client 192.168.2.0/24 -> deny` | [chapter 11](11-rule-model.md) |
| `hash` | `listener public host shop.example.com -> upstream 10.0.0.20:443,10.0.0.21:443 lb hash` | [chapter 14](14-routing.md) |
| `header` | `host api.internal.example -> upstream 10.0.0.20:80 header set User-Agent=titer%20gateway header remove X-Debug-*` | [chapter 10](10-elite-chains.md) |
| `host` | `host .tiktok.com,.tiktokcdn.com -> deny` | [chapter 3](03-first-proxy.md) |
| `hostlist` | `hostlist ads -> deny` | [chapter 12](12-host-lists.md) |
| `http` | `listener local,local6 proto http -> deny` | [chapter 6](06-transparent.md) |
| `ja4` | `ja4 t13d190900_* -> deny reset` | [chapter 11](11-rule-model.md) |
| `lb` | `listener web -> upstream 10.0.0.11:80,10.0.0.12:80,10.0.0.8:80 lb rr` | [chapter 14](14-routing.md) |
| `leastconn` | `listener public host www.example.com -> upstream 10.0.0.10:443,10.0.0.11:443,10.0.0.12:443 lb leastconn` | [chapter 14](14-routing.md) |
| `listener` | `listener sni,sni80 -> deny` | [chapter 9](09-dns.md) |
| `log` | `alpn acme-tls/1 -> allow log` | [chapter 11](11-rule-model.md) |
| `mark` | `host .example.com -> mark 0x2` | [chapter 11](11-rule-model.md) |
| `mon` | `time mon-fri 22:00-06:00 client 192.168.2.0/24 -> deny` | [chapter 11](11-rule-model.md) |
| `no` | `ech no host .intranet.example -> allow` | [chapter 11](11-rule-model.md) |
| `nohost` | `nohost -> deny` | [chapter 11](11-rule-model.md) |
| `per` | `host .googlevideo.com -> ratelimit 8mbit per client` | [chapter 7](07-tproxy-quic.md) |
| `proto` | `proto udp -> deny` | [chapter 5](05-socks5.md) |
| `proxy_protocol` | `listener behind-lb host blog.example.com -> upstream 10.0.0.12:8443 proxy_protocol v2` | [chapter 8](08-sni-reverse.md) |
| `quic` | `proto quic host .googlevideo.com -> deny` | [chapter 7](07-tproxy-quic.md) |
| `ratelimit` | `host .googlevideo.com -> ratelimit 8mbit per client` | [chapter 7](07-tproxy-quic.md) |
| `remove` | `host api.internal.example -> upstream 10.0.0.20:80 header set User-Agent=titer%20gateway header remove X-Debug-*` | [chapter 10](10-elite-chains.md) |
| `reset` | `listener sinkweb -> deny reset` | [chapter 1](01-what-titer-is.md) |
| `response` | `listener guest proto http -> header anonymous header remove upgrade response remove Server,X-Powered-By` | [chapter 10](10-elite-chains.md) |
| `rr` | `listener web -> upstream 10.0.0.11:80,10.0.0.12:80,10.0.0.8:80 lb rr` | [chapter 14](14-routing.md) |
| `rule` | `client 192.168.2.0/24 host .backup.example -> ratelimit 2mbit per rule` | [chapter 14](14-routing.md) |
| `sat` | `time DAYS HH:MM-HH:MM` | titer.conf(5) |
| `set` | `host api.internal.example -> upstream 10.0.0.20:80 header set User-Agent=titer%20gateway header remove X-Debug-*` | [chapter 10](10-elite-chains.md) |
| `sun` | `time DAYS HH:MM-HH:MM` | titer.conf(5) |
| `thu` | `time DAYS HH:MM-HH:MM` | titer.conf(5) |
| `time` | `time mon-fri 22:00-06:00 client 192.168.2.0/24 -> deny` | [chapter 11](11-rule-model.md) |
| `tls` | `nohost proto tls -> deny` | [chapter 11](11-rule-model.md) |
| `tls_max` | `tls_max 1.1 -> deny alert` | [chapter 11](11-rule-model.md) |
| `tls_min` | `tls_min 1.3 host .pay.example -> allow` | [chapter 11](11-rule-model.md) |
| `tue` | `time DAYS HH:MM-HH:MM` | titer.conf(5) |
| `udp` | `proto udp -> deny` | [chapter 5](05-socks5.md) |
| `udp_port` | `listener quic proto udp udp_port 443 -> deny` | [chapter 7](07-tproxy-quic.md) |
| `upstream` | `listener web host www.example.com,example.com,blog.example.com -> upstream 10.0.0.11:80` | [chapter 8](08-sni-reverse.md) |
| `v1` | `listener public host legacy.example -> upstream 10.0.0.41:8080 proxy_protocol v1` | [chapter 14](14-routing.md) |
| `v2` | `listener behind-lb host blog.example.com -> upstream 10.0.0.12:8443 proxy_protocol v2` | [chapter 8](08-sni-reverse.md) |
| `via` | `host .corp.example -> via http://127.0.0.1:3911` | [chapter 10](10-elite-chains.md) |
| `wed` | `time DAYS HH:MM-HH:MM` | titer.conf(5) |
| `weighted` | `listener public host api.example.com -> upstream 10.0.0.30:443@3,10.0.0.31:443@1 lb weighted` | [chapter 14](14-routing.md) |
| `yes` | `connect_mismatch yes -> deny` | [chapter 4](04-http-proxy.md) |
