# 11. The rule model

<!-- handbook: part III, kind overview -->

This chapter covers evaluation order, every condition and action with an example, the `deny` modes and what each client sees, the `--match` workflow.

## What it covers

Every connection titer takes is decided by its rules: one line per rule, conditions on the left of `->`, actions on the right. The chapter describes how a rule is written and in which order the rules are tried, every condition and every action with an example, the answer each kind of client gets when it is denied (the block pages), and how a rule set is tried without traffic (`titer --match`) before it is used.

The other chapters of this part build on it: host lists and the sources rules come from (chapter 12), changing the rules of a running titer (chapter 13), and the actions that choose the way to the destination (chapter 14). Every word of the grammar is listed in chapter 22 and in `man 5 titer.conf`, section RULES.

## Diagram

![One connection is decided in order: titer reads the hello and takes its facts, the host index gives the candidate rules in file order, the first rule whose conditions all hold decides (the default when none does), then the actions are applied and the access-log line is written when the connection ends](../img/rule-order.svg)

titer reads the start of the connection (at most `hello_max` bytes, for at most `hello_timeout`): a TLS ClientHello gives the server name, the ALPN protocols, the highest TLS version, the ECH flag and the JA4 fingerprint; a plain HTTP request gives the Host. Together with what titer knows itself (the client's address, the listener, the destination, the time) these are the facts the conditions test. The rules are tried in file order and the first whose conditions all hold decides; the rules after it are not consulted. When none holds, `default` decides (`default allow` unless titer.conf says `default deny`).

## In detail

### A rule

```titer-rules
# conditions                             -> actions
host .ads.example                        -> deny reset
host www.example.com client 10.0.9.0/24  -> deny alert
host .example.com                        -> mark 0x2
nohost                                   -> deny
proto quic ech yes                       -> deny
```

```titer-check
host pixel.ads.example => 1
host www.example.com client 10.0.9.4 => 2
host www.example.com client 10.0.1.4 => 3
client 10.0.1.4 => 4
proto quic host other.test ech yes => 5
host other.test => default
```

- A rule is one line. Conditions are separated by spaces and all of them must hold; `*` alone is the condition that every connection meets. A list inside one condition is written with commas and no spaces (`host .netflix.com,.nflxvideo.net`); entries in one rule list: at most 16, larger sets belong in a host list.
- `#` starts a comment; empty lines are ignored. Several `rules` lines in titer.conf are read in the order given, as one rule set. Rules in one rule set: at most 2^24; host lists in one rule set: at most 64.
- A rule numbers its place in the whole rule set (`rule=3` in the access log, `rule 3` in `titer --match`), with the rules added at run time (chapter 13) first.
- A mistake is refused when the rules are loaded, with the file, the line and the reason; titer never guesses, and a rule set with a mistake is not used at all (at the start titer does not start, on a reload the rules in use stay).

**Order.** The first rule that holds wins, even when a later one is more specific:

```titer-rules
host .example.com    -> deny
host www.example.com -> allow
```

```titer-check
host www.example.com => 1
```

The exception works only with `host www.example.com -> allow` written first. A rule set therefore starts with the exceptions, goes on with the specific rules and ends with the general ones, often `* -> allow` or `* -> deny` as the last line.

**The host index.** Rules with a `host` condition are found through an index: a name of five labels costs at most ten look-ups, whatever the number of rules, and the candidates are then checked in file order, so the result is always the one a scan from the top would give. Rule sets of 100000 host rules cost little: 91,349 new connections a second through a reverse listener whose 100000 host rules come before the one that holds, 107,258 with 100 of them.

### Conditions

| Condition | Holds when | Example |
|---|---|---|
| `host P,...` | the name the client announced (SNI, Host, the CONNECT or SOCKS target) matches a pattern: `example.com` that name only, `*.example.com` the names below it, `.example.com` both, `*` any name; compared by whole labels | `host .netflix.com,.nflxvideo.net` |
| `hostlist NAME,...` | the name is in one of these host lists (chapter 12); not with `host` or `nohost` in one rule | `hostlist ads` |
| `nohost` | no usable name was announced (an IP address, an SSH session, a hello without SNI) | `nohost proto tls` |
| `client CIDR,...` | the client's address is in one of the networks (an IPv4 network also matches IPv4-mapped IPv6 clients) | `client 192.168.2.0/24` |
| `dst CIDR,...` | the destination address is in one of the networks: where a transparent connection was sent, the address a proxy client asked for, or the first address of the name (looked up for this rule); a name that is a number (`127.1`, `2130706433`) is looked up as the address it spells, so `dst` decides it and a `host` rule sees only the name as written | `dst 169.254.0.0/16` |
| `listener NAME,...` | the connection came to a listener with this `name=` | `listener guest` |
| `proto P,...` | the protocol: `tls`, `http`, `quic`, or `udp` (a SOCKS5 UDP destination) | `proto quic` |
| `alpn P,...` | the client offered one of these ALPN protocols (exact) | `alpn acme-tls/1` |
| `ja4 PATTERN` | the JA4 fingerprint matches a shell pattern (`*`, `?`, `[...]`) | `ja4 t13d190900_*` |
| `ech yes\|no` | the ClientHello carries an Encrypted Client Hello extension, or not (browsers send one also when they do not use ECH) | `ech yes` |
| `tls_min V`, `tls_max V` | the highest TLS version offered is at least, at most V (1.0 to 1.3); never holds for a connection that is no TLS | `tls_max 1.1` |
| `connect_mismatch yes\|no` | the name the client sent does not belong to where it connects (domain fronting): a proxy or socks client asked for one name and the TLS hello in the tunnel names another; or the destination is an address the client chose (a CONNECT to an address, a transparent, tproxy or quic listener) and it is none of the addresses of the TLS name or Host, looked up by titer | `connect_mismatch yes` |
| `time DAYS HH:MM-HH:MM` | local time is in the window on one of the days (`*`, `mon`, `mon-fri`, `sat-mon`, `tue,thu`); the start included, the end not; a window that passes midnight belongs to the day it starts on | `time mon-fri 22:00-06:00` |

Each condition of the table, in one rule set:

```titer-rules
host www.example.com                    -> allow
host *.example.net                      -> deny
hostlist ads                            -> deny reset
nohost proto tls                        -> deny
client 192.168.2.0/24 host .tiktok.com -> deny
dst 169.254.0.0/16                      -> deny
listener guest proto quic               -> deny
alpn acme-tls/1                         -> allow log
ja4 t13d190900_*                        -> deny reset
ech yes host .intranet.example          -> deny alert
tls_max 1.1                             -> deny alert
connect_mismatch yes                    -> deny
time mon-fri 22:00-06:00 client 192.168.2.0/24 -> deny
*                                       -> allow
```

```titer-list ads
tracker.example
```

```titer-check
host www.example.com => 1
host a.example.net => 2
host example.net => 14
host tracker.example => 3
host x.tracker.example => 14
proto tls => 4
client 192.168.2.7 host www.tiktok.com => 5
host x.example dst 169.254.169.254 => 6
listener guest proto quic host a.example => 7
host a.example alpn acme-tls/1 => 8
host a.example ja4 t13d190900_9dc949149365_97f8aa674fd9 => 9
host app.intranet.example ech yes => 10
host a.example tls 1.1 => 11
host a.example connect_mismatch yes => 12
client 192.168.2.7 host a.example time tue 23:00 => 13
client 192.168.2.7 host a.example time sat 05:00 => 13
client 192.168.2.7 host a.example time sat 07:00 => 14
host a.example => 14
```

`*.example.net` does not take `example.net` itself (rule 14 decides it); a name in a list of the format `plain` written without a leading dot covers that name only, so `x.tracker.example` passes; the window of Friday 22:00 runs into Saturday 06:00, so Saturday 05:00 is in it.

The conditions with their other values: a SOCKS5 UDP destination, plain HTTP, a hello without ECH, a CONNECT whose tunnel names the host asked for, a hello that offers TLS 1.3:

```titer-rules
listener socks proto udp                  -> deny
proto http host .example.com              -> allow
ech no host .intranet.example             -> allow
connect_mismatch no host .partner.example -> allow
tls_min 1.3 host .pay.example             -> allow
*                                         -> deny
```

```titer-check
listener socks proto udp host a.example => 1
proto http host www.example.com => 2
host app.intranet.example => 3
host app.intranet.example ech yes => 6
host api.partner.example connect_mismatch no => 4
host api.partner.example connect_mismatch yes => 6
host api.pay.example tls 1.3 => 5
host api.pay.example tls 1.2 => 6
```

**`connect_mismatch` on connections to an address.** A client that resolves names itself (every client of a transparent, tproxy or quic listener, a proxy or socks client that asks for an address) connects to an address of its own choice and sends the name in its TLS hello or Host header. Under an allow-list, the allowed name alone says nothing about where the connection goes: `CONNECT 203.0.113.9:443` with the TLS name of an allowed host would reach any server. When the matching reaches a rule with `connect_mismatch` whose other conditions hold, titer looks the name up with its own resolver and the connection counts as a mismatch when the destination address is none of the name's A and AAAA addresses, or when the lookup fails or takes longer than `connect_timeout`; the error log says `connect_mismatch: ADDRESS is not an address of NAME` or `the name NAME could not be looked up`. Rule sets without `connect_mismatch` make no such lookup. Names whose answers differ from one resolver to the next (content delivery networks, split DNS) can count as a mismatch when the client's resolver gave another address than titer's, so the condition belongs in allow-lists, before the rule that allows, and with the allowed names, so that no other connection waits for a lookup:

```titer-rules
host .partner.example connect_mismatch yes -> deny
host .partner.example                      -> allow
*                                          -> deny
```

```titer-check
host api.partner.example connect_mismatch yes => 1
host api.partner.example => 2
host other.example connect_mismatch yes => 3
```

**What a connection without a name meets.** A rule with `host` or `hostlist` never holds for it; `nohost` and the other conditions do. A plain HTTP request without a Host, a TLS hello without SNI, a protocol in which the server speaks first (SSH, SMTP on a redirected port: titer waits `hello_timeout` and then decides without a name) all count as `nohost`.

### Actions

| Action | Effect | Example |
|---|---|---|
| `allow` | the connection goes to its destination (also when a rule gives no verdict) | `* -> allow` |
| `deny [close\|reset\|alert]` | refused; what the client sees is below | `host .ads.example -> deny reset` |
| `mark N` | a firewall mark on the connection to the destination, for policy routing (chapter 14); on FreeBSD the routing table (FIB) N | `-> mark 0x2` |
| `dev IFNAME` | connect through this interface (chapter 14); on FreeBSD through the routing table (FIB) of the interface | `-> dev wg0` |
| `bind IP\|classifier` | connect from this local address, or the one a classifier service names (chapter 14) | `-> bind 203.0.113.7` |
| `upstream HOST:PORT,...` | connect there instead of the original destination; `lb rr\|weighted\|hash\|leastconn` chooses among several (chapter 14) | `-> upstream 10.0.0.10:443,10.0.0.11:443 lb leastconn` |
| `via URL` | through another proxy, `socks5://` or `http://` (chapter 10) | `-> via socks5://127.0.0.1:1080` |
| `proxy_protocol v1\|v2` | a PROXY protocol header with the client's address before the data (chapter 8) | `-> upstream 10.0.0.20:8443 proxy_protocol v2` |
| `ratelimit RATE [per conn\|client\|rule]` | bandwidth in each direction (chapter 14) | `-> ratelimit 10mbit per client` |
| `header ...`, `response remove ...` | header privacy for plain HTTP (chapter 10) | `-> header anonymous` |
| `log` | each decision of the rule in titer's log at level info (below) | `-> allow log` |

Actions combine where they make sense: `mark 0x2 ratelimit 10mbit per client log`. Combinations that cannot work are refused when the rules load, for example a `deny` that also routes:

```sh doctest
d=$(mktemp -d)
printf 'listen 127.0.0.1:3910 proxy\nrules rules.conf\n' > "$d/titer.conf"
echo 'host www.example.com -> deny upstream 10.0.0.5:443' > "$d/rules.conf"
! titer -t -c "$d/titer.conf" 2> "$d/err"
sed "s|$d/||g" "$d/err"
rm -r "$d"
```
```
titer: rules.conf:1: 'deny' cannot be combined with routing actions
```

### deny, and what each client sees

A user who meets the policy should see that it is one, not a network fault. A bare `deny` therefore answers what it can, by protocol:

| Rule | Plain HTTP request | TLS (HTTPS, any TLS client) | a proxy's or SOCKS `CONNECT` | anything else | access log |
|---|---|---|---|---|---|
| `deny` | `403 Forbidden`: the block page (HTML) when the request accepts `text/html`, else `Forbidden` as text | the fatal TLS alert `access_denied` | 403 before any tunnel; SOCKS5 reply 2, SOCKS 4 reply 91 | the connection closed | `denied` |
| `deny alert` | the 403 page | the TLS alert | 200, then the alert inside the tunnel | the TLS alert | `denied` |
| `deny close` | closed without an answer (a proxy listener's absolute-form request still gets the 403 page) | closed | 403 (reply 2, 91): a proxy's client always gets an answer | closed | `denied` |
| `deny reset` | a TCP reset | a TCP reset | a TCP reset | a TCP reset | `denied` |

The `CONNECT` column is the answer of a decision on the name or address asked for, made before titer answers the `CONNECT`; a rule that needs the tunnel's first bytes is decided after the 200 (the TLS column then applies).

A QUIC flow of a denied name is dropped (chapter 7); over TCP the page or the alert follows. A plain HTTP request inside a CONNECT or SOCKS tunnel is answered like one sent directly.

What the browsers make of it:

| Answer | Firefox | Chrome, Chromium, Edge |
|---|---|---|
| the 403 page | the page | the page |
| TLS alert `access_denied` | SSL_ERROR_ACCESS_DENIED_ALERT | ERR_SSL_PROTOCOL_ERROR |
| `deny close` on TLS | PR_END_OF_FILE_ERROR | ERR_CONNECTION_CLOSED |
| `deny reset` | PR_CONNECT_RESET_ERROR | ERR_CONNECTION_RESET |
| `deny` and `deny close` through the proxy listener (HTTPS): the `CONNECT` answered 403 | "The proxy server is refusing connections" (proxyConnectFailure) | ERR_TUNNEL_CONNECTION_FAILED |

Each answer was loaded with Firefox ESR 153, Chrome 158, Chromium 160 and Edge 158 (Linux). Edge 157, Chrome 158 and Firefox ESR 153 on Windows 11 showed the same codes and pages through the system's proxy setting, and Chrome 133 on Android 16 through the Wi-Fi network's proxy, the 403 of a denied `CONNECT` included (ERR_TUNNEL_CONNECTION_FAILED, and Firefox's proxyConnectFailure). What curl shows is measured below.

**The block page.** The built-in page names the host, the rule's position, the client, the time and the connection's number (the number `titerctl conns` shows, and the access log's field `conn` when `access_log_format` names it; docs/MONITORING.md "Access log"), so a helpdesk can find the rule. It carries titer's butterfly mark and name above a card with these facts, follows the light or dark setting of the browser and fits a phone screen from 320 px wide as well as a desktop; the mark is inline SVG and the styles are inline, so the page (about 2.3 KB) loads nothing from outside. The built-in error page (502, 504, 508) has the same look with an amber stripe instead of the red one, and examples/pages/deny.html and error.html start from it. `deny_page FILE` replaces it with a page of the site's own: a template whose placeholders `{{host}}`, `{{rule}}`, `{{client}}`, `{{time}}` and `{{id}}` are filled in, every value HTML-escaped. A template with another `{{name}}` is refused at the start, by `titer -t` and on a reload (the page in use stays); it is read again on every reload.

A complete setup of the answers, on an HTTP proxy listener, as root on the titer machine (rule 1 keeps the proxy's clients away from the titer machine itself, its metrics endpoint included, as in chapter 4):

```sh lab router
mkdir -p /etc/titer /var/log/titer /run/titer
cat > /etc/titer/titer.conf <<'EOF'
listen 192.168.1.1:3910 proxy name=http
rules rules.conf
deny_page deny.html
access_log /var/log/titer/access.log
admin 127.0.0.1:9180
admin_users none
admin_socket /run/titer/titer.sock
EOF
cat > /etc/titer/rules.conf <<'EOF'
dst 127.0.0.0/8,::1/128,169.254.0.0/16,fe80::/10 -> deny
host www.tiktok.com   -> deny
host ads.example      -> deny reset
host tracker.example  -> deny close
host malware.example  -> deny alert log
*                     -> allow
EOF
cat > /etc/titer/deny.html <<'EOF'
<!doctype html><title>Blocked</title>
<h1>{{host}} is blocked</h1><p>Rule {{rule}}, request {{id}}, {{time}}. The helpdesk knows why.</p>
EOF
chmod 644 /etc/titer/deny.html
titer -t -c /etc/titer/titer.conf
systemctl restart titer
```

From a client, plain HTTP: a browser gets the page, other programs the text.

```sh lab client
curl -s -o /dev/null -w '%{http_code}\n' -x http://192.168.1.1:3910 http://www.tiktok.com/
curl -s -x http://192.168.1.1:3910 http://www.tiktok.com/
curl -s -H 'Accept: text/html' -x http://192.168.1.1:3910 http://www.tiktok.com/ | sed -n 2p | sed 's/request [0-9]*, [-0-9T:Z]*/request N, TIME/'
```
```
403
Forbidden
<h1>www.tiktok.com is blocked</h1><p>Rule 2, request N, TIME. The helpdesk knows why.</p>
```

HTTPS through the same listener: titer decides each `CONNECT` on the name asked for before it answers it. `deny` and `deny close` get 403 instead of a tunnel (a proxy's client always gets an answer), `deny reset` a reset, and `deny alert`, whose answer belongs inside a TLS session, success and then the alert:

```sh lab client os=linux
for h in www.tiktok.com ads.example tracker.example malware.example; do
  curl -sS -o /dev/null -x http://192.168.1.1:3910 https://$h/ 2>&1 |
    sed -e "s/^/$h: /" -e 's/OpenSSL[^:]*: error:[0-9A-F]*:SSL routines:://' -e 's/ *$//' || true
done
```
```
www.tiktok.com: curl: (56) CONNECT tunnel failed, response 403
ads.example: curl: (56) Recv failure: Connection reset by peer
tracker.example: curl: (56) CONNECT tunnel failed, response 403
malware.example: curl: (35) tlsv1 alert access denied
```

On OpenBSD, with its curl (8.24, LibreSSL 4.4): a refused `CONNECT` is exit 7, and LibreSSL names the alert in its own words:

```sh lab client os=openbsd
for h in www.tiktok.com ads.example tracker.example malware.example; do
  curl -sS -o /dev/null -x http://192.168.1.1:3910 https://$h/ 2>&1 |
    sed -e "s/^/$h: /" -e 's/OpenSSL[^:]*: error:[0-9A-F]*:SSL routines:://' -e 's/ *$//' || true
done
```
```
www.tiktok.com: curl: (7) CONNECT tunnel failed, response 403
ads.example: curl: (56) Recv failure: Connection reset by peer
tracker.example: curl: (7) CONNECT tunnel failed, response 403
malware.example: curl: (35) TLS connect error: error:14004419:SSL routines:CONNECT_CR_SRVR_HELLO:tlsv1 alert access denied
```

On FreeBSD, with its curl (8.24, OpenSSL 3.5): a refused `CONNECT` is exit 7, and OpenSSL names the alert with its error code:

```sh lab client os=freebsd
for h in www.tiktok.com ads.example tracker.example malware.example; do
  curl -sS -o /dev/null -x http://192.168.1.1:3910 https://$h/ 2>&1 |
    sed -e "s/^/$h: /" -e 's/OpenSSL[^:]*: error:[0-9A-F]*:SSL routines:://' -e 's/ *$//' || true
done
```
```
www.tiktok.com: curl: (7) CONNECT tunnel failed, response 403
ads.example: curl: (56) Recv failure: Connection reset by peer
tracker.example: curl: (7) CONNECT tunnel failed, response 403
malware.example: curl: (35) TLS connect error: error:0A000419:SSL routines::tlsv1 alert access denied
```

curl's exit 56 is a failed `CONNECT` (the proxy's answer, or a reset before it), 35 a failed TLS handshake inside the tunnel. A rule that needs what only the tunnel's first bytes tell (`proto`, `alpn`, `ja4`, `ech`, `tls_min`, `tls_max`, `connect_mismatch`) and would allow is decided after the answer, as before: the alert then comes inside the tunnel. "Deny and error answers" below has the answer of every case.

The access log has one line per connection with the rule and the result, and `/metrics` counts what the clients got (`page` for the HTTP answers and the 403 of a `CONNECT`, `alert`, `reset`, `close`, `reply` for a SOCKS reply code):

```sh lab router
awk '{ print $5, $7, $8 }' /var/log/titer/access.log
curl -s http://127.0.0.1:9180/metrics | grep -E '^titer_(connections_denied_total|deny_answers_total\{answer="(page|alert|close|reset|reply)")'
```
```
www.tiktok.com rule=2 denied
www.tiktok.com rule=2 denied
www.tiktok.com rule=2 denied
www.tiktok.com rule=2 denied
ads.example rule=3 denied
tracker.example rule=4 denied
malware.example rule=5 denied
titer_connections_denied_total 7
titer_deny_answers_total{answer="page"} 5
titer_deny_answers_total{answer="alert"} 1
titer_deny_answers_total{answer="close"} 0
titer_deny_answers_total{answer="reset"} 1
titer_deny_answers_total{answer="reply"} 0
```

| Metric | Counts |
|---|---|
| `titer_connections_denied_total` | connections a rule or the default denied |
| `titer_host_denied_total{host}` | denied connections per host name (the hosts with the most denials) |
| `titer_deny_answers_total{answer}` | denied connections by what the client got: `page` (the 403 page or text, also the 403 of a `CONNECT`), `alert`, `close`, `reset`, `reply` (a SOCKS reply code) |
| `titer_error_answers_total{answer}` | connections that failed before anything was relayed, by what the client got: `page` (502, 504, 508 with the error page), `alert`, `reply` (a SOCKS reply code); a reset is not counted here |

A Grafana panel of `sum by (answer) (rate(titer_deny_answers_total[5m]))` shows how the policy is met; a sudden rise of `alert` for one host in `topk(10, rate(titer_host_denied_total[1h]))` is often a new application behind a blocked name.

### Deny and error answers

A refusal is not the only answer titer gives itself: a connection it cannot make (a name that does not resolve, a refused port, no answer within `connect_timeout`, a loop) is answered too, as far as the protocol allows, so that the client says what went wrong instead of "connection reset". What a client gets, by what titer has read:

| Case | Answer |
|---|---|
| plain HTTP (any listener but socks, also the first request inside a tunnel), denied | 403 with the block page (`deny_page`) |
| plain HTTP, the destination failed | 502 (504 for a timeout, 508 for a loop through `via`) with the error page (`error_page`) |
| a proxy listener's `CONNECT`, denied by the name asked for | 403 before any tunnel |
| a `CONNECT`, the destination failed | 502 or 504 before any tunnel |
| a SOCKS5 `CONNECT`, denied / failed | reply 2 (not allowed by ruleset) / 4 (host unreachable: a name that does not resolve), 5 (refused), 6 (TTL expired: a timeout), 3 (network unreachable); SOCKS 4: reply 91 |
| a `CONNECT` whose rules need the tunnel's first bytes | 200 (success) first, then as TLS or plain HTTP below |
| a TLS ClientHello (transparent, tproxy, sni, reverse listeners, and such tunnels), denied | the fatal alert `access_denied` (49) |
| a TLS ClientHello, the destination failed | the fatal alert `unrecognized_name` (112) for a name that does not resolve, `internal_error` (80) for the rest |

The proxy's answers (403, 502, 504, 508 of a proxy or socks listener) carry `Proxy-Status` (RFC 9209) with the cause: `http_request_denied`, `dns_error`, `dns_timeout`, `connection_refused`, `connection_timeout`, `destination_ip_unroutable`, `destination_ip_prohibited`, `proxy_loop_detected`, `destination_unavailable`. The access log keeps the result it always had (`denied`, `resolve-failed`, `connect-failed`, `connect-timeout`, ...); a `CONNECT` decided before its answer has the protocol `unknown` (nothing came through the tunnel). titer.conf(5) "ANSWERS" has the whole mapping.

A `CONNECT` to a port nothing listens on, and the same as a plain HTTP request (curl asks the proxy, then shows its answer; the line of text is what a client that does not accept HTML gets):

```sh lab client
curl -s -o /dev/null -w '%{http_connect}\n' -x http://192.168.1.1:3910 https://www.example.com:1/ || true
curl -s -D - -x http://192.168.1.1:3910 http://www.example.com:1/ | tr -d '\r' |
  grep -E '^(HTTP|Proxy-Status)|^Bad Gateway' | sed 's/titer-[0-9a-f]*/NAME/'
```
```
502
HTTP/1.1 502 Bad Gateway
Proxy-Status: NAME; error=connection_refused
Bad Gateway: The destination refused the connection.
```

(`NAME` is the proxy's name: `proxy_name`, else a random one per machine.)

**The error page.** The built-in page has the look of the block page: the host, the status, the reason (the access-log result), a sentence on the cause, the client, the time and the connection's number. `error_page FILE` replaces it with a template: the placeholders of `deny_page` and `{{status}}` (`502 Bad Gateway`), `{{reason}}` (`resolve-failed`) and `{{detail}}` (the sentence), every value HTML-escaped; the same checks and reloads as `deny_page`. examples/pages/ has a block page and an error page to start from.

**Before or after the tunnel.** Connecting before the answer costs no time: the client sends its TLS hello one round trip after the 200, and titer connected to the server in that time before as well (a measurement gave the same medians, within 0.5 ms, at 20 and 80 ms to the client and 50 and 4 ms to the server). The deny answer that belongs inside a TLS session (`deny alert`) still gets the 200 first.

### Every refusal, and what the client sees

Every way titer refuses or fails a connection, by what the client gets:

| Case | What the client gets | access log |
|---|---|---|
| a rule's or a host list's `deny`, plain HTTP on proxy, transparent and sni listeners | 403 with the block page (`deny_page`) or the line `Forbidden` | `denied` |
| the same for a `CONNECT` decided on the name | 403 before any tunnel (curl 56) | `denied` |
| the same, TLS on transparent and sni listeners | the alert `access_denied` (49) | `denied` |
| a SOCKS5 `CONNECT`, denied | reply 2 (curl 97) | `denied` |
| a dns listener's question for a denied name | 0.0.0.0 (`::` for AAAA), or with `deny_answer=titer` titer's address, whose plain HTTP gets the block page (chapter 9) | `denied` |
| a QUIC flow of a denied name | dropped; the client falls back to TCP, which gets the page or the alert (chapter 7) | `denied` |
| a destination that fails (no address, refused, no answer, a loop) | 502, 504, 508 with the error page (`error_page`), SOCKS reply 4, 5, 6, a TLS alert 112 or 80 (above) | `resolve-failed`, `connect-failed`, ... |
| a proxy listener's request without a valid login (`proxy_users`) | 407 with `Proxy-Authenticate` and the login page (`auth_page`), also for a `CONNECT` | `auth-required` |
| a login without the feature of its role (`proxy_user_features`) | 403 with the block page | `user-feature` |
| a proxy listener's request titer cannot take (malformed 400, too slow 408, head too large 431, overloaded 503, a loop through `Via` 508) | that status with the error page | `bad-request` (`idle-timeout` for a 408 before any byte), `error`, `loop` |
| a proxy listener's client over `max_connections_per_client` (over `max_connections`) | 429 (503) with `Retry-After: 1` and the limit page (`limit_page`), at once, without keeping the connection | not logged (counted in `titer_connections_refused_total{reason="limit"}`) |
| the same on other listeners | a TCP reset: nothing is read from such a connection, so no answer could be in its protocol | not logged |

Request bytes are never written back as they came: the host on a page is the parsed name (letters, digits, `.-_`, at most 253), every value is HTML-escaped, and a user name of a login is never put on a page. A malformed or unknown first message on a transparent, tproxy or sni listener is closed without an answer: titer cannot tell what protocol the client speaks, so any answer could be misread.

**The login and limit pages.** The 407 of a proxy listener with logins (chapter 4) and the 429 of a client over `max_connections_per_client` are pages too, in the look of the block page with a blue and a violet stripe; `auth_page FILE` and `limit_page FILE` replace them with templates that have the placeholders of `error_page` (`{{rule}}` is empty: nothing was decided; the limit page's `{{host}}` and `{{id}}` are empty too, since the connection is refused before anything of it is read). examples/pages/ has both. The limit answer does not make a connection of the client's: its request, when it has not arrived with the connection, is waited for 1 second at most (by at most 8 such clients a worker, the others answered at once), then the page or the line goes out and the connection is closed; a client at its limit costs titer a few KiB for that second at most. A second proxy beside the first (an instance of titer@.service, chapter 10) with at most two connections per client, two held open and a third request (retried for up to 5 s until the two are counted):

```sh lab router
cat > /etc/titer/limited.conf <<'EOF'
listen 192.168.1.1:3911 proxy name=limited
rules rules.conf
max_connections_per_client 2
EOF
titer -t -c /etc/titer/limited.conf > /dev/null
systemctl start titer@limited
```

```sh lab client
cat > /tmp/limit.py <<'PY'
import socket, subprocess, time
held = [socket.create_connection(("192.168.1.1", 3911)) for _ in range(2)]
for _ in range(50):
    r = subprocess.run(["curl", "-s", "-i", "-x", "http://192.168.1.1:3911", "http://www.example.com/"],
                       capture_output=True, text=True)
    if r.stdout.startswith("HTTP/1.1 429"):
        break
    time.sleep(0.1)
for line in r.stdout.replace("\r", "").splitlines():
    if line.startswith(("HTTP/", "Retry-After", "Too Many")):
        print(line)
r = subprocess.run(["curl", "-s", "-H", "Accept: text/html", "-x", "http://192.168.1.1:3911", "http://www.example.com/"],
                   capture_output=True, text=True)
print([l for l in r.stdout.splitlines() if "<h1>" in l][0])
PY
python3 /tmp/limit.py
```
```
HTTP/1.1 429 Too Many Requests
Retry-After: 1
Too Many Requests: This client has as many connections open at the same time as one client may have.
<main><h1>Too many connections</h1>
```

### The router's own pages: pages_host

`pages_host NAME` gives the router's pages a name of the network's own: `http://NAME/` (a neutral page), `/denied` (the page of `deny_page`, 403) and `/sign-in` (the page of `auth_page`, 200, to read only: the browser's login prompt comes from the proxy's 407, and the built-in page says that the router never asks for a password on a web page). titer answers the name itself before any rule, on every listener: a request for it is never relayed or resolved, and a rule such as `* -> deny` or `* -> upstream` never sees it. A dns listener answers it with titer's address (never a loopback or link-local one), a name under it with NXDOMAIN, so the name never reaches `dns_upstream`. Over TLS the free titer answers the alert unrecognized_name, so that a browser that tries HTTPS first takes plain HTTP at once. The pages are made for links: a note on the network's intranet, a sign posted at the reception.

```titer-conf
pages_host pages.example.internal
deny_page /etc/titer/pages/deny.html
auth_page /etc/titer/pages/auth.html
listen 192.168.50.1:53 dns name=landns
listen 192.168.50.1:80 sni name=pages80
listen 192.168.50.1:443 sni name=pages443
dns_upstream 9.9.9.9
```

The pages carry the facts of the visit only: `{{client}}` and `{{time}}` are filled, `{{host}}`, `{{rule}}` and `{{id}}` are empty (no URL can make a page name a site), and nothing of the request is written back. A template there gets a Content-Security-Policy that allows inline styles and images of the same host only: no script, no outside resource, no form. The name follows the owner's rule: `home.arpa` and `internal` are reserved for local names and taken as they are; `lan`, `home`, `corp`, `intranet`, `localdomain` and `test` are taken with a warning, as any later top-level domain could be delegated under the first five and another network's DNS answers them, and `test` is reserved for testing (RFC 6761); any other name is refused. A laptop that keeps `http://pages.example.lan/sign-in` in its history meets, on another network, whatever that network serves under the same name: the router itself never asks for a password on a page.

The answers are counted in `titer_internal_pages_total{page,scheme}` (`rate(titer_internal_pages_total{page="denied"}[5m])` is the rate of visits of `/denied`) and logged with the result `internal-page`; `titer_internal_page_failures_total{reason}` counts TLS requests for the name answered with the alert (`unable`: plain HTTP only there; `limit`: the sessions were all under way, or one client held its share).

### Trying rules without traffic: --match

`titer --match FACTS` (`-m`) loads the configuration and its rules, and prints the rule that would decide a connection with these facts, with its file and line:

```sh doctest
titer -c examples/titer.conf --match "host www.netflix.com client 192.168.1.20"
```
```
rule 1 (examples/rules.conf:4): mark 0x2
```

Facts are written like conditions: `host NAME`, `client IP`, `dst IP`, `listener NAME`, `proto tls|http|quic|udp`, `alpn P1,P2`, `ja4 FINGERPRINT`, `ech yes|no`, `connect_mismatch yes|no`, `tls 1.0|1.1|1.2|1.3`, and `time DAY HH:MM`. Facts left out count as absent: no name, no listener, no ALPN, no JA4, no ECH, no `connect_mismatch`; `client` is 192.0.2.1, `proto` `tls`, `tls` `1.3` (none for `proto http`) and `time` the current local time.

The workflow for a change: the new rules in a copy, `titer -t` on it (every file and line it names is a mistake), `titer --match` with the facts of the connections the change is about and of some it must not touch, then the copy renamed into place (chapter 13). The same check runs in the documentation of titer: each `titer-check` block of this handbook is a list of facts and the rule they must reach, tested on every build.

On the running titer, `log` writes each decision of a rule at level info (the access log has every connection anyway): the listener, the client, the host, the protocol, the rule with its file and line, and `allowed` or `denied`:

```sh lab router
journalctl -u titer | grep -o 'host=malware.*'
```
```
host=malware.example proto=unknown: rule 5 (/etc/titer/rules.conf:5): denied
```

(`proto=unknown`: the decision on the `CONNECT`, before its answer; its tunnel then only gets the alert.)

## Where to go next

- Host lists of blocklists and the sources of rules and lists, files, Redis and Riak: chapter 12.
- Changing the rules of a running titer, and what open connections keep: chapter 13.
- The actions that route (`mark`, `dev`, `bind`, `upstream`, `lb`, health checks, `ratelimit`): chapter 14.
- Every directive, condition and action word: chapters 21 and 22, `man 5 titer.conf`.
