# 1. What titer is

<!-- handbook: part I, kind overview -->

This chapter covers what titer does in one picture, and which chapter serves which goal.

## What it covers

titer is a proxy that decides by name. A client opens a connection; titer reads the first bytes the client sends, takes the facts it needs from them (the name of the site, the client, the listener, the time, the JA4 fingerprint), picks a verdict and a route with the first rule that holds, connects, sends the bytes it read and then relays both directions unchanged. For TLS the client receives the server's own certificate: titer holds no keys and needs no certificates.

The same rules serve every way a connection can reach titer: sent to a configured proxy (HTTP, SOCKS5 and SOCKS 4), redirected by a router (transparent, TPROXY, QUIC), addressed to titer as a reverse proxy, steered by titer's own DNS answers (dns and sni listeners). A rule can allow or deny, choose the way out (a source address, an interface, a firewall mark, an upstream server or a list of them, another proxy), limit bandwidth and rewrite plain HTTP heads. Every connection leaves an access-log line; metrics, statistics and events follow from the same decisions.

titer is one program of the C library only, small enough for a router (chapter 2): a configuration it cannot carry out is refused when it starts or is checked (`titer -t`), so that it never silently does less than it says.

## Diagram

![Clients reach titer in one of eight ways (proxy, socks, transparent, tproxy, quic, reverse, sni, dns); titer reads the hello of each connection, the first rule that holds decides with its actions (allow, deny, a route, an upstream, another proxy), the connection is relayed to the server, and every connection leaves an access-log line, metrics and optionally events](../img/overview.svg)

One connection, from its start to its record:

![One connection: the client connects to a listener and titer checks the connection limits, reads the hello within hello_timeout and hello_max, the first rule that holds decides, a denied connection gets its answer and an allowed one is connected within connect_timeout, the bytes read are sent and both directions relayed until both sides end or idle_timeout passes, then the access-log line is written](../img/decision-path.svg)

## In detail

### The bytes titer reads

Each connection is decided once, from what the client sends before any encryption starts:

| Protocol | Bytes read | Facts taken from them |
|---|---|---|
| TLS over TCP | the ClientHello, put together from as many records as it spans | server name (SNI), ALPN list, highest offered TLS version, presence of Encrypted Client Hello, JA4 fingerprint |
| plain HTTP | the request head (request line and header fields), at most `hello_max` | target host: the absolute-form URL, then the CONNECT authority, then `Host` |
| QUIC (HTTP/3) | the client's Initial packets, decrypted with the keys every QUIC endpoint can derive from the connection ID | the same facts as TLS, from the ClientHello inside; JA4 with the `q` prefix |
| anything else | nothing usable within `hello_timeout` | no name; the connection is decided by its other facts |

Besides those, every decision knows the client's address (or the address a PROXY protocol header gives), the listener the connection arrived on, the protocol (`tls`, `http`, `quic`, `udp`), the proxy login and the local time.

- **Names** are compared in one form: lower case, one trailing dot dropped. A name that breaks the hostname rules (characters other than letters, digits, `-`, `_` and dots, a label over 63 characters, more than 253 in total, an empty label such as `a..b`) counts as no name. Internationalized names arrive in their ASCII form (`xn--...`): rules are written in that form.
- **What cannot be read is refused**, never passed on undecided: a ClientHello or request head that titer cannot read completely (ClientHello: a 16 KiB message, 128 extensions, 512 cipher suites at most), and HTTP requests that could be read in more than one way (two `Host` fields, a space before the colon, folded lines, lines ending in a bare LF, `user@host` in the host, a target and a `Host` naming different hosts). A server could still read a name in them that no rule allowed.
- **JA4** is a fingerprint of the TLS client software (cipher suites, extensions, signature algorithms, versions, ALPN), for example `t13d1517h2_8daaf6152771_cb7bf5808d99` for a recent Chrome. It identifies a client implementation, not a user; the values are those of Wireshark and other JA4 tools.

### What "never decrypts" implies

titer never decrypts: it sees only what a client announces in the clear. That decides what rules can express:

- **No URLs, paths, queries or cookies of HTTPS.** A rule matches `www.example.com`, never `www.example.com/login`. Rules have no path condition at all; `header` actions change plain HTTP fields but do not decide on them.
- **No content of answers.** Nothing the server sends is examined; titer does not filter by page content, file type or malware signature.
- **The name is what the client claims.** On transparent, tproxy and quic listeners titer connects to the address the client used, not to the name in the hello. A client that sends an allowed name to the address of another server reaches that server: name rules decide what ordinary clients reach; they are not a barrier against a client built to lie. A firewall that limits destinations by address, or an `sni` listener (which connects to the name, never to an address the client chose), closes that gap.
- **Encrypted Client Hello hides the real name.** With ECH only the outer, public name of the provider is visible. titer detects the extension (`ech yes`) and can deny it. Chrome sends an ECH extension even when it hides nothing ("GREASE"), so its presence alone does not prove a hidden name.
- **DNS over HTTPS and other tunnels are names like any other.** A DoH server is reached by a TLS connection with its own SNI (`dns.google`, `cloudflare-dns.com`), which a rule or a list can deny; what passes inside an allowed tunnel is invisible.

In exchange, titer works without a certificate authority on the clients, without breaking certificate pinning and without holding anyone's keys; a compromised titer exposes names and metadata, not content.

### Listener modes

Each `listen` line has an address, a mode and optionally a name that rules can match (`listener NAME`). The mode fixes who connects to titer and where the destination comes from:

| Mode | Who connects to titer | Destination | Client setup | Needs | Chapter |
|---|---|---|---|---|---|
| `proxy` | clients set to use an HTTP proxy | the CONNECT authority or the request URL | proxy setting, PAC file | optional `proxy_users` logins | 3, 4 |
| `socks` | clients set to use SOCKS5 (or SOCKS 4 and 4a) | the SOCKS request; UDP ASSOCIATE per datagram | SOCKS setting | optional `proxy_users` logins | 5 |
| `transparent` | clients that think they connect to the server; a router redirects them | the original destination (`SO_ORIGINAL_DST`) | none | an nftables `redirect` rule | 6 |
| `tproxy` | as transparent, without address translation | the original destination | none | nftables `tproxy`, a policy route, CAP_NET_ADMIN | 7 |
| `quic` | UDP flows (HTTP/3) taken over by TPROXY | the original destination | none | nftables `tproxy` for UDP, CAP_NET_ADMIN | 7 |
| `reverse` | clients of a public site, whose DNS points to titer | the deciding rule's `upstream` | none | CAP_NET_BIND_SERVICE below port 1024 | 8 |
| `sni` | clients that reached titer by name | the hello's name, resolved by titer, on the listener's port | DNS answers titer's address | CAP_NET_BIND_SERVICE below port 1024 | 8, 9 |
| `dns` | DNS clients (UDP and TCP) | answers: blocked, titer's address, or forwarded to `dns_upstream` | resolver = titer | CAP_NET_BIND_SERVICE for port 53 | 9 |

On every mode except `dns`, a rule can replace the destination with `upstream` or send the connection through another proxy with `via`. The transparent modes refuse a connection whose destination is titer itself, so a client pointed at a transparent port directly ends as a loop instead of reaching titer again. A configuration may mix modes; every listener is served by the same workers and the same rules:

```titer-conf
listen 0.0.0.0:8443 transparent name=lan
listen 0.0.0.0:9443 tproxy keep_client_ip name=guests
listen 0.0.0.0:4433 quic name=q
listen 0.0.0.0:443 reverse name=public
listen 10.0.0.2:443 sni name=internal
listen 10.0.0.2:3910 proxy name=http
listen 10.0.0.2:1080 socks name=socks
listen 10.0.0.2:53 dns name=resolver
dns_upstream 9.9.9.9
```

### One connection, start to end

1. A client connects to a listener (or sends a datagram to a quic or dns listener). Limits are checked first: over `max_connections` (65536 by default) or `max_connections_per_client`, the connection is reset at once.
2. titer reads the hello: at most `hello_max` bytes (16704 by default) within `hello_timeout` (5 s by default). Nothing readable in time (a protocol where the server speaks first, such as SSH) means a decision without a name.
3. The first matching rule (or `default`) gives the verdict and the route.
4. A denied connection gets the 403 page (plain HTTP) or a TLS alert, or is closed or reset as the rule says (chapter 11). An allowed one is connected to its destination (original, upstream, resolved name, or through `via`) within `connect_timeout` (5 s by default, per address tried).
5. titer sends the bytes it read and relays both directions unchanged, with half-closes and resets passed on, until both sides finish or nothing moves for `idle_timeout` (5 minutes by default).
6. One line goes to the access log with the listener, client, name, rule, result and bytes each way; counters go to `/metrics`, denials optionally to the event stream.

The timers, the threads that carry each step and the memory each step holds are described in docs/ARCHITECTURE.md; every result of the access log in docs/MONITORING.md "Access log".

### Use in security and network research

titer is a policy point, not a capture tool, but the facts it reads and the records it writes serve research on networks and clients that the researcher is authorized to observe: a lab, a malware sandbox, a test network, or a network whose users have agreed to it. What it adds to a packet capture is a decision per connection, taken from the same bytes a censor, a firewall or a filtering product would see, and a way to change that decision by name, client or JA4 fingerprint while everything else stays equal.

- **Malware sandbox and sinkhole.** A `dns` listener answers the names of a C2 list with titer's address, an `sni` listener receives the connections that follow, and the rules send them to an analysis server (which sees the client's complete TLS handshake, unchanged), reset them, or let chosen ones out. A sample that checks the addresses it gets can still notice the sinkhole.
- **Client fingerprinting.** JA4 rules separate browsers, libraries, scanners and malware families that keep their fingerprint while changing names (`ja4 t13d190900_9dc949149365_*`), on TCP and on QUIC; `titer --match` checks a JA4 fingerprint list against a policy offline.
- **Adoption measurements.** Rules by `ech`, `tls_max`, `alpn` and `proto quic` measure how much traffic of a network uses Encrypted Client Hello, old TLS versions, HTTP/2 or HTTP/3, per client network and time of day (each access-log line names the deciding rule).
- **How applications react to blocking.** The same name can be refused in each way a filter refuses: `deny close`, `deny reset`, `deny alert`, a dropped QUIC flow, a blocked DNS answer, a slow link (`ratelimit`), a time window. Whether an application falls back from HTTP/3 to TCP, switches to DNS over HTTPS or ECH, retries, or shows an error is then observed in a repeatable way.
- **Views from several vantage points.** Per-name routing (`via socks5://` to a remote host or Tor, `dev wg0`, `mark`, `bind`) sends chosen names out through another network while the rest leaves directly.
- **Ambiguity and evasion attempts.** titer refuses HTTP requests that servers could read differently (results `malformed-http`, `bad-hello`) and matches a CONNECT name that differs from the SNI inside, and a name sent to an address that is none of its own (`connect_mismatch`, the forms of domain fronting).
- **Datasets without identities.** `client_address truncate` or `client_address hash` names clients by network or by a keyed hash in every record, so logs and counts can be shared without client addresses.

A sinkhole for a malware lab, with the C2 names in a host list:

```titer-list c2
0.0.0.0 c2.example
```

```titer-rules
listener sinkdns hostlist c2  -> allow
listener sinkweb hostlist c2  -> upstream 10.9.0.5:443 log
listener sinkweb              -> deny reset
```

```titer-conf
listen 10.9.0.1:53 dns name=sinkdns
listen 10.9.0.1:443 sni name=sinkweb
dns_upstream 9.9.9.9
list c2 c2.hosts format hosts
rules rules.conf
access_log syslog json
events unix:/run/collector/titer.sock
client_address truncate 24 48
```

```titer-check
host beacon.c2.example listener sinkweb => 3
host c2.example listener sinkweb => 2
host www.example.org listener sinkdns => forwarded
```

## Where to go next

| Goal | Chapter |
|---|---|
| see it work in five minutes: a proxy and a browser | [3](03-first-proxy.md) |
| a proxy for an office: browsers, a PAC file, programs, logins | [4](04-http-proxy.md) |
| SOCKS5 for programs, with UDP; SOCKS 4 and 4a for older clients | [5](05-socks5.md) |
| filter a LAN without touching the clients (a router), or this computer's own programs | [6](06-transparent.md) |
| keep the clients' addresses; take HTTP/3 | [7](07-tproxy-quic.md) |
| one public address for several HTTPS sites; the PROXY protocol | [8](08-sni-reverse.md) |
| block by DNS for devices nobody configures | [9](09-dns.md) |
| leave no proxy trace; chain proxies; strip cookies and addresses from plain HTTP | [10](10-elite-chains.md) |
| write rules: the order, every condition and action, what a client sees for a denial | [11](11-rule-model.md) |
| blocklists and host lists, from files, feeds, Redis or Riak, for a fleet | [12](12-host-lists.md) |
| change rules while titer runs | [13](13-live-rules.md) |
| route by name: a second uplink, a VPN, load balancing, bandwidth limits | [14](14-routing.md) |
| run it as a service, upgrade, monitor, control, in containers and fleets | [15](15-service.md) to [19](19-containers-fleets.md) |
| a symptom and its cause | [20](20-troubleshooting.md) |
| every directive, rule word, metric, tool and limit | [21](21-directives.md) to [25](25-glossary-limits.md) |
