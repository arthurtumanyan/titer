# 10. Elite listeners, chains and header privacy

<!-- handbook: part II, kind task -->

This chapter covers elite listeners (no proxy trace), chains of proxies (`via`), and the privacy of plain HTTP heads.

## What it does and when to use it

**Chains of proxies.** `via http://HOST:PORT` (HTTP `CONNECT`) or `via socks5://HOST:PORT` (SOCKS5, no login) on a rule sends its connections through another proxy: the head office's proxy for the company's names, a VPN gateway, an SSH tunnel (`ssh -D`). titer passes the client's host name (SNI or Host) and port, so the next proxy resolves the name itself; the TLS session stays end to end between client and server. A chain that comes back to itself (A sends a name through B, B through A) is found by titer's own name in the `Via` field (RFC 9110 7.6.3) and answered `508 Loop Detected` at the first return.

**Elite listeners.** A proxy judge (a page that prints the headers it received) tells three kinds of proxy apart: transparent ones pass the client's address on (`X-Forwarded-For`), anonymous ones hide it but announce themselves (`Via`), elite ones leave no trace. The listen option `elite` makes a listener elite.

**Header privacy.** Plain HTTP passes through titer in the clear, and with it what the client's software tells every server: cookies, the page it came from (`Referer`), its name and version (`User-Agent`), the addresses other proxies added. `header` and `response` actions rewrite those heads, on every kind of listener. TLS is never touched.

## Diagram

![A client uses the office proxy titer edge-office, an elite listener: plain HTTP reaches the server without titer's Via and without the fields that name a client or a proxy; rules send the corporate names via http to the head office's proxy titer-hq, whose CONNECT carries Via 1.1 edge-office; when hq sends a name back through edge-office, edge-office finds its own name in Via and answers 508 Loop Detected; header anonymous removes cookies and the user agent as well](../img/chain-via.svg)

## What is needed

- titer with the build features `via`, `headers` and `httpproxy` (every package and the default build).
- The next proxy of the chain and its address. Here the head office's proxy `hq` is a second titer, run as the instance `titer@hq` of the same machine (`titer@.service` runs `/etc/titer/NAME.conf`); at a real site it is the head office's proxy at its own address.

## Files

The office proxy: an elite listener for the staff, a listener for guests whose plain HTTP leaves without cookies or software versions, the company's names through the head office's proxy. As root on the titer machine:

```sh lab router
mkdir -p /etc/titer /var/log/titer /var/log/titer/hq
cat > /etc/titer/titer.conf <<'EOF'
# the office proxy: elite for the staff, anonymous plain HTTP for guests, a chain to the head office
listen 192.168.1.1:3910 proxy elite name=office
listen 192.168.1.1:3912 proxy name=guest
proxy_name edge-office
rules rules.conf
default allow
admin_socket /run/titer/titer.sock
access_log /var/log/titer/access.log
EOF
cat > /etc/titer/rules.conf <<'EOF'
# 1. the company's names through the head office's proxy
host .corp.example                -> via http://127.0.0.1:3911
# 2. guests: plain HTTP without cookies, addresses or software versions; no protocol upgrades
listener guest proto http         -> header anonymous header remove upgrade response remove Server,X-Powered-By
*                                 -> allow
EOF
titer -t -c /etc/titer/titer.conf | grep valid
systemctl restart titer
```
```
titer: configuration /etc/titer/titer.conf is valid: 2 listener(s), 3 rule(s) from 1 file(s)
```

The head office's proxy, with a rule that (by mistake) sends one name back to the office, so that the loop check can be seen:

```sh lab router
cat > /etc/titer/hq.conf <<'EOF'
# the head office's proxy (an instance of titer@.service)
listen 127.0.0.1:3911 proxy name=hq
proxy_name hq
rules hq-rules.conf
default allow
access_log /var/log/titer/hq/access.log
EOF
cat > /etc/titer/hq-rules.conf <<'EOF'
# a mistake: this name goes back through the office proxy
host loop.corp.example -> via http://192.168.1.1:3910
*                      -> allow
EOF
titer -t -c /etc/titer/hq.conf | grep valid
systemctl enable --now titer@hq
```
```
titer: configuration /etc/titer/hq.conf is valid: 1 listener(s), 2 rule(s) from 1 file(s)
```

| Value | Meaning | Here |
|---|---|---|
| `elite` | the listener's rewritten request heads carry no `Via` and no field that names a client or a proxy | the staff's listener |
| `proxy_name edge-office` | titer's name in `Via` (default: `titer-` and 8 random hex digits, new at each start, which tells a server neither the host nor the version) | |
| `via http://127.0.0.1:3911` | the next proxy: `http://` sends `CONNECT`, `socks5://` a SOCKS5 request | the head office's proxy |
| `header anonymous` | the privacy preset (table below) | guests |
| `header remove upgrade` | no WebSocket or other upgrade on that listener | guests |
| `response remove Server,X-Powered-By` | fields of the server's answer removed | |

**What `elite` removes.** Every plain HTTP request head titer rewrites on such a listener (each absolute-form request of a proxy listener, and requests rewritten by `header` rules on any listener) reaches the server without titer's `Via`, without the `Via` entries the client sent, and without `Forwarded`, `X-Forwarded-*`, `X-Forwarded`, `Forwarded-For`, `X-Real-IP`, `Client-IP`, `True-Client-IP`, `X-Client-IP`, `X-Cluster-Client-IP`, `X-Originating-IP`, `CF-Connecting-IP`, `Proxy-Connection`, `X-Proxy-ID`. Cookies, `User-Agent` and fields of `header set` stay (`header anonymous` removes those as well). What titer passes on without rewriting is not changed: a `CONNECT` tunnel and the TLS inside it, and plain HTTP through a SOCKS5 or transparent listener without a `header` rule. Loop detection stays: the `CONNECT` titer sends to a `via http://` proxy goes to that proxy, not to the server, and still carries titer's `Via`. `elite` is refused on dns and quic listeners.

**The header actions:**

| Action | Effect |
|---|---|
| `header anonymous` | removes From, Referer, Cookie, Via (titer's own entry too), Forwarded, `X-Forwarded-*`, X-Real-IP, Client-IP, True-Client-IP, X-Client-IP, X-Cluster-Client-IP, X-Originating-IP, CF-Connecting-IP; User-Agent becomes `Mozilla/5.0`; Set-Cookie is removed from responses |
| `header remove NAME,...` | removes request fields; `NAME*` is a prefix (`X-Debug-*`) |
| `header set NAME=VALUE` | replaces a request field; `%20` is a space, `%XX` any printable byte |
| `response remove NAME,...` | removes response fields |

The actions can be repeated and combined in one rule; header actions: 32 names per direction, 8 `header set`, values of 256 bytes per rule. Host, Content-Length and Transfer-Encoding are never changed, so a rule cannot make titer and the server disagree about where a request ends. A connection with such a rule carries one request: titer sends `Connection: close` both ways, leaves out the hop-by-hop fields, passes the body on up to its end, and drops what a client sends after it (a pipelined request); requests whose end is ambiguous (both Content-Length and Transfer-Encoding, two Content-Length fields, a coding other than chunked, a malformed chunk) get `400 Bad Request` (`bad-request`): these are the inputs of request smuggling. An answer that is no HTTP response head within `hello_max` bytes resets the connection (`bad-response`).

WebSocket and other upgrades work through such a rule: a request that asks for one keeps `Upgrade` and gets `Connection: upgrade`; a `101 Switching Protocols` answer is rewritten like any head and then the bytes pass unchanged both ways. A `101` to a request that did not ask for an upgrade closes the connection (`bad-response`). More rules of the same kind:

```titer-rules
# an internal service gets a fixed client name and loses its debugging fields
host api.internal.example -> upstream 10.0.0.20:80 header set User-Agent=titer%20gateway header remove X-Debug-*
# some domains through an SSH tunnel (ssh -D 127.0.0.1:1080 -N -f user@jump.example.net), the rest directly
host .example.org,.example.net -> via socks5://127.0.0.1:1080
*                              -> allow
```

```titer-check
host api.internal.example proto http => 1
host www.example.org                 => 2
host www.wikipedia.org               => 3
```

A request whose `Via` entries take 1024 bytes or more (joined with `, `) is refused too (508): Via entries carried: 1024 bytes, no real chain is that long. Through `via socks5://`, SOCKS5 listeners and tunnels nothing carries a name; there titer's check of its own addresses protects within one machine. `bind`, `dev` and `mark` apply to the connection to the next proxy; with an `upstream` list, the next proxy is asked for each upstream in turn until one works.

## Client side

The staff set the proxy `192.168.1.1:3910`, guests `192.168.1.1:3912` (chapter 4 for every browser and program, and a PAC file that hands each network its port). Nothing in the clients changes for the chain or the header rules. A proxy judge is any page that prints the request it received; the checks use the lab server's `/headers`, which does exactly that.

## Checks

The staff's elite listener: plain HTTP reaches the server without `Via` and without the address field the client sent; its cookie and its software's name stay:

```sh lab client
curl -sS -x http://192.168.1.1:3910 -H 'Cookie: s=1' -H 'X-Forwarded-For: 10.9.9.9' -A 'Firefox/153.0' \
    http://www.example.com/headers | grep -i -E '^(via|x-forwarded-for|forwarded|cookie|user-agent|connection):'
```
```
User-Agent: Firefox/153.0
Cookie: s=1
Connection: close
```

The guests' listener with `header anonymous`: no cookie, a generic `User-Agent`, and no `Via` either:

```sh lab client
curl -sS -x http://192.168.1.1:3912 -H 'Cookie: s=1' -H 'X-Forwarded-For: 10.9.9.9' -A 'Firefox/153.0' \
    http://www.example.com/headers | grep -i -E '^(via|x-forwarded-for|forwarded|cookie|user-agent|connection):'
```
```
User-Agent: Mozilla/5.0
Connection: close
```

A listener that is neither (the head office's proxy, asked directly on the titer machine) announces itself and passes the client's fields on:

```sh lab router
curl -sS -x http://127.0.0.1:3911 -H 'X-Forwarded-For: 10.9.9.9' http://www.example.com/headers |
    grep -i -E '^(via|x-forwarded-for):'
```
```
X-Forwarded-For: 10.9.9.9
Via: 1.1 hq
```

The chain: a company name goes through the head office's proxy (its access log has the connection, from the office proxy), and the name the head office sends back is refused at its first return:

```sh lab client
curl -sS -o /dev/null -w '%{http_code}\n' -x http://192.168.1.1:3910 https://git.corp.example/
curl -s -o /dev/null -w '%{http_code}\n' -x http://192.168.1.1:3910 http://loop.corp.example/
```
```
200
508
```

```sh lab router
grep -o 'git.corp.example tls rule=2 ok' /var/log/titer/hq/access.log
journalctl -u titer | grep -o 'refusing a request that has passed this titer before.*'
journalctl -u titer@hq | grep -o 'proxy .*, connection to loop.corp.example port 80: .*' | sed 's/^proxy [0-9.:]*,/proxy office,/'
awk '{ print $2, $5, $6, $7, $8 }' /var/log/titer/access.log /var/log/titer/hq/access.log | grep 'loop'
```
```
git.corp.example tls rule=2 ok
refusing a request that has passed this titer before (Via: edge-office): it would loop
proxy office, connection to loop.corp.example port 80: status 508
office - unknown rule=0 loop
office loop.corp.example http rule=1 via-failed
hq loop.corp.example unknown rule=1 via-failed
```

In order: the office sent the request through hq (its rule 1, `via`, a `CONNECT` to hq); hq decided that `CONNECT` on the name asked for (protocol `unknown`: nothing had come through the tunnel yet) and, before answering it, sent it back through the office (hq's rule 1); the office found its own name in the `Via` of hq's `CONNECT` and answered 508 (`loop`, before any rule); hq logs its `via` as failed and answers the office's `CONNECT` with that 508 instead of a tunnel; the office logs its `via` as failed too and answers the client's request with 508 and the error page. The client gets `508 Loop Detected` at once, instead of a pile of connections between the two machines. A request over HTTPS gets the same 508, as the answer to the client's own `CONNECT`.

## Logs and Grafana

A loop is refused before any rule (`rule=0 loop`) and counted, as connections to titer's own address are; the proxy whose `via` met the 508 logs it:

```
titer[warn]: refusing a request that has passed this titer before (Via: edge-office): it would loop
titer[info]: proxy 192.168.1.1:3910, connection to loop.corp.example port 80: status 508
```

| Metric | Shows |
|---|---|
| `titer_connections_refused_total{reason}` | `loop`: a request with titer's own name in `Via`, or a connection to titer itself |
| `titer_connections_ended_total{result}` | `via-failed` (the next proxy refused or could not be reached), `bad-request`, `bad-response` |

The statistics (`titerctl stats`, and `GET /stats` of an admin endpoint) show the instance's name and listen modes (`proxy_name`, `roles`), which tells the proxies of a chain apart in a fleet:

```sh lab router
titerctl stats | jq -c '{proxy_name, roles}'
```
```
{"proxy_name":"edge-office","roles":["proxy"]}
```

An alert on loops after a change of the chain's rules: `increase(titer_connections_refused_total{reason="loop"}[10m]) > 0`.

## Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| HTTP 508 Loop Detected (plain HTTP), or a connection that ends at once (HTTPS) | the chain comes back to this titer: a `via` rule of the next proxy sends the name back | the next proxy's rules; both access logs show the path |
| `via-failed` | the next proxy refused (a SOCKS5 reply code, an HTTP status other than 2xx) or did not answer | titer's log names the reason: `proxy 127.0.0.1:3911, connection to NAME port 443: ...` |
| a judge still shows the client's address | the request was not rewritten: a CONNECT tunnel, or plain HTTP through a socks or transparent listener without a `header` rule | a `header anonymous` rule for that listener, or `elite` on a proxy listener |
| a site breaks for guests | `header anonymous` removed its cookies, or `header remove upgrade` its WebSocket | a rule without them for that host, before the guests' rule |
| `bad-request` for a client | a request whose length is ambiguous (smuggling attempt, or a broken client) | as meant |

## Undo

As root on the titer machine:

```sh lab router
systemctl disable --now titer@hq
systemctl disable --now titer
rm -f /etc/titer/hq.conf /etc/titer/hq-rules.conf
```
