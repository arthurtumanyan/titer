# 8. sni and reverse listeners

<!-- handbook: part II, kind task -->

This chapter covers the sni listener, a reverse proxy for several sites, and the PROXY protocol to backends.

## What it does and when to use it

**A reverse proxy for several HTTPS sites.** One public address serves several sites, each sent to its own servers by the name in the TLS hello (and plain HTTP by its `Host` field). The certificates and keys stay on the servers: titer never holds a key and never decrypts. A `reverse` listener receives connections addressed to titer itself; the `upstream` of the deciding rule is the destination, with load balancing and health checks (chapter 14); a connection that no rule gives an upstream is closed (`no-upstream`).

**The PROXY protocol.** A server behind titer sees titer's address as the client. `proxy_protocol v1|v2` on a rule sends a header with the client's address and port before the client's bytes; servers that understand it (nginx `listen ... proxy_protocol`, HAProxy `accept-proxy`, Postfix, Dovecot) then log and decide by the real client. In the other direction, `proxy_protocol` on a listener makes titer expect such a header from a load balancer in front of it, and use the client address it names.

**An sni listener** needs no rule per site: it connects to the name in the TLS hello (or the HTTP `Host`), resolved by titer, on the port the client connected to. Clients reach it because a DNS server answers their names with titer's address (chapter 9 makes titer that DNS server), so no firewall redirect is needed; and the destination is always the name, never an address the client chose.

## Diagram

![Clients of the internet reach titer at 203.0.113.10 port 443, directly or through a load balancer that sends a PROXY protocol header; titer reads the name in the TLS hello and sends www.example.com to two servers in turn, blog.example.com to one server with a PROXY protocol v2 header that names the client, and refuses other names; certificates and keys stay on the servers; an sni listener connects to the name itself instead of an upstream](../img/sni-reverse.svg)

![Clients connect to titer as the site; the rule picks the upstream](../img/mode-reverse.svg)

![Clients reach titer by name; titer resolves the name from the hello and connects to it](../img/mode-sni.svg)

## What is needed

- The sites' DNS names pointing at titer's public address (`203.0.113.10`); for the sni listener, a DNS server that answers the chosen names with titer's LAN address (chapter 9).
- Ports 80 and 443: the unit gives titer `CAP_NET_BIND_SERVICE` (chapter 15); no other capability.
- The build features `balance` (upstream lists, health checks) and `proxyproto`, in every package and the default build.
- Servers that speak the PROXY protocol where a rule sends it (nginx: `listen 8443 ssl proxy_protocol;` and `set_real_ip_from 203.0.113.10; real_ip_header proxy_protocol;`).

## Files

titer.conf: the public HTTPS and HTTP listeners, one behind a load balancer that sends the PROXY protocol, and an sni listener for the LAN. As root on the titer machine:

```sh lab router
mkdir -p /etc/titer /var/log/titer
cat > /etc/titer/titer.conf <<'EOF'
# reverse proxy: sites by name to their servers; an sni listener for the LAN
listen 203.0.113.10:443 reverse name=https
listen 203.0.113.10:80 reverse name=web
listen 203.0.113.10:8443 reverse proxy_protocol name=behind-lb
listen 192.168.1.1:443 sni name=edge
rules sites.conf
default deny
health_check tcp
health_interval 5s
health_timeout 2s
hello_timeout 5s
connect_timeout 5s
admin_socket /run/titer/titer.sock
admin 127.0.0.1:9180
admin_users none
access_log /var/log/titer/access.log
EOF
cat > /etc/titer/sites.conf <<'EOF'
# 1-2. behind the load balancer: its clients' addresses come from the PROXY header
listener behind-lb client 198.51.100.0/24          -> deny close
listener behind-lb host blog.example.com           -> upstream 10.0.0.12:8443 proxy_protocol v2
# 3-4. HTTPS by the name in the TLS hello
listener https host www.example.com,example.com    -> upstream 10.0.0.11:443,10.0.0.12:443 lb rr
listener https host blog.example.com               -> upstream 10.0.0.12:8443 proxy_protocol v2
# 5. plain HTTP by the Host header
listener web host www.example.com,example.com,blog.example.com -> upstream 10.0.0.11:80
# 6. the LAN's sni listener: the site's names, connected to by name
listener edge host .example.com                    -> allow
# 7. anything else on the public listeners: closed without an answer
listener https,web,behind-lb                       -> deny close
EOF
titer -t -c /etc/titer/titer.conf | grep valid
systemctl restart titer
```
```
titer: configuration /etc/titer/titer.conf is valid: 4 listener(s), 7 rule(s) from 1 file(s)
```

Each rule names its listener: without `listener https`, a plain HTTP request for www.example.com would match the HTTPS rule and be sent to the servers' HTTPS port. `default deny` refuses what no rule allows (the sni listener's other names).

| Value | Meaning | Here |
|---|---|---|
| `203.0.113.10` | the public address the sites' DNS names point at | |
| `10.0.0.11`, `10.0.0.12` | the sites' servers; `:8443` the one that expects the PROXY protocol | |
| `lb rr` | the servers in turn; `hash` keeps each client on one, `leastconn` picks the least busy (chapter 14) | |
| `proxy_protocol v2` | the binary header; `v1` the text form (nginx, Apache httpd, HAProxy, Postfix and Dovecot take both) | |
| `proxy_protocol` on the listen line | a header is required from whatever connects to that port | the load balancer's port 8443 |
| `198.51.100.0/24` | a network the rules refuse by the address the load balancer passes on | |
| `health_check tcp`, `health_interval 5s`, `health_timeout 2s` | each upstream checked every 5 s; down after `health_fall` failures (default 3) | |
| `192.168.1.1:443 sni` | the sni listener on the LAN address | |

The load balancer in front of port 8443 sends the header (HAProxy: `server titer 203.0.113.10:8443 send-proxy-v2`; AWS NLB: "Proxy protocol v2" on the target group; nginx stream: `proxy_protocol on;`). The header an AWS NLB sends, with AWS's TLV 0xEA (the VPC endpoint id) and the TLVs of CRC32C and a unique id after the addresses, was emulated by HAProxy 3.0 (`proxy-v2-options authority,crc32c,unique-id`, `set-proxy-v2-tlv-fmt(0xEA)`; tests/integ/test_aws_proxyv2.py): titer skips the TLVs, takes addresses and TLVs of up to 1024 bytes and logs the client behind the balancer; no real NLB was run. A connection without a valid header, or whose header is still incomplete after `hello_timeout`, is reset (`bad-proxy-header`) and never forwarded; the header is trusted only on listeners where it is configured, and only the sender should reach such a listener (a firewall rule for its address). The header's client address is then used for the rules (`client`), the per-client limit, the access log and titer's own outgoing header.

The header's destination address (where the client connected to on the sender) is the original destination only on transparent and tproxy listeners: there titer connects to it. sni and reverse listeners choose the destination themselves (the name, the upstream), so the header's destination is never connected to there and `dst` rules do not see it; it is only passed on as the destination of a header titer sends. When client and destination are of different address families, titer's header says `UNKNOWN` (v1) or `UNSPEC` (v2), as the specification requires. On sni, proxy and socks listeners whose rule has an `upstream`, the destination is a name: the header names the address the client connected to (titer's own).

An upstream may be given by name (`upstream backend.internal:443`): it is resolved for every connection, without holding up others; its addresses are tried in turn, then the next upstream of the list. Health checks, up and down state and `leastconn` counts apply to upstreams given as addresses only.

**The sni listener** connects to any name a client sends, so titer refuses one on a public address or on all addresses unless `open_proxy yes` is set; here its rule allows only the site's own names. titer resolves the names with the system resolver (`/etc/hosts`, then `/etc/resolv.conf`), which must give the real addresses: when it is the DNS server that answers with titer's address, every name comes back to titer and the connection is refused as a loop (Troubleshooting).

## Client side

The sites' clients need nothing: the DNS records of the names point at `203.0.113.10` (A records; AAAA for an IPv6 listener). For the sni listener the LAN's DNS answers the chosen names with `192.168.1.1` (chapter 9). The servers behind titer turn on the PROXY protocol on the port that receives it, and take the client address from it:

| Server | Setting |
|---|---|
| nginx | `listen 8443 ssl proxy_protocol;` and, for its logs and `$remote_addr`, `set_real_ip_from 203.0.113.10; real_ip_header proxy_protocol;` |
| Apache httpd | `RemoteIPProxyProtocol On` (mod_remoteip) in the virtual host |
| HAProxy | `bind :8443 accept-proxy` |
| Postfix | `smtpd_upstream_proxy_protocol = haproxy` |
| Dovecot | `haproxy_trusted_networks = 203.0.113.10` and `haproxy = yes` on the listener |

Each setting was run behind titer with headers of both versions (nginx 1.31.9, Apache httpd 2.4.71, HAProxy 3.0, Postfix of Debian 13, Dovecot 2.3.21: each named the client behind titer), and HAProxy's `send-proxy-v2` and nginx stream's `proxy_protocol on;` in front of a titer listener with `proxy_protocol`, by tests/integ/test_proxyproto_servers.py.

## Checks

From a client of the internet (`--resolve` stands in for the DNS records): the HTTPS site from its two servers in turn, the blog with the client's address in the PROXY header its server received (the server answers with it), the HTTP site, and a name no rule serves:

```sh lab client
for i in 1 2 3 4; do curl -sS --resolve www.example.com:443:203.0.113.10 https://www.example.com/; done | sort -u
curl -sS --resolve blog.example.com:443:203.0.113.10 https://blog.example.com/ | sed 's/:[0-9]* (/ (/'
curl -sS -o /dev/null -w '%{http_code}\n' --resolve www.example.com:80:203.0.113.10 http://www.example.com/
curl -s -o /dev/null -w '%{http_code}\n' --resolve other.example:443:203.0.113.10 https://other.example/ || true
```
```
hello from 10.0.0.11
hello from 10.0.0.12
hello from 10.0.0.12, client 192.168.1.20 (v2)
200
000
```

Behind the load balancer: curl sends the PROXY header a load balancer would (`--haproxy-protocol`, with the client address it names): a client of an allowed network reaches the blog's server with its address passed on, one of the refused network does not, and a connection without a header is reset:

```sh lab client
curl -sS --haproxy-protocol --haproxy-clientip 192.0.2.4 --resolve blog.example.com:8443:203.0.113.10 \
    https://blog.example.com:8443/ | sed 's/:[0-9]* (/ (/'
curl -s -o /dev/null -w '%{http_code}\n' --haproxy-protocol --haproxy-clientip 198.51.100.9 \
    --resolve blog.example.com:8443:203.0.113.10 https://blog.example.com:8443/ || true
curl -s -o /dev/null -w '%{http_code}\n' --resolve blog.example.com:8443:203.0.113.10 https://blog.example.com:8443/ || true
```
```
hello from 10.0.0.12, client 192.0.2.4 (v2)
000
000
```

The sni listener, from a LAN client to which the DNS gave titer's address: a site's name is connected to by name, another name is refused (`default deny`, the TLS alert):

```sh lab client
curl -sS --resolve www.example.com:443:192.168.1.1 https://www.example.com/
curl -s -o /dev/null -w '%{http_code}\n' --resolve www.tiktok.com:443:192.168.1.1 https://www.tiktok.com/ || true
```
```
hello from 10.0.0.11
000
```

On the titer machine: the state of the servers of the list (1 up, 0 down; an upstream given alone has none) and the access-log lines of the PROXY protocol listener, with the clients its header named (the connection without a header keeps its own address):

```sh lab router
titerctl metrics | grep '^titer_backend_up' | sort
grep ' behind-lb ' /var/log/titer/access.log | awk '{ sub(/:[0-9]+$/, "", $3); print $3, $5, $7, $8 }'
```
```
titer_backend_up{backend="10.0.0.11:443"} 1
titer_backend_up{backend="10.0.0.12:443"} 1
192.0.2.4 blog.example.com rule=2 ok
198.51.100.9 blog.example.com rule=1 denied
192.168.1.20 - rule=0 bad-proxy-header
```

## Logs and Grafana

The access-log line of a reverse listener has the upstream as its destination; behind a PROXY protocol listener the client is the one the header named. `bad-proxy-header` counts connections without a valid header, `no-upstream` those no rule gave an upstream, and an sni listener's names end as `no-destination` (no name: an address in the URL, an old client), `resolve-failed` or `resolve-timeout` (the lookup took longer than `connect_timeout`).

| Metric | Shows |
|---|---|
| `titer_backend_up{backend}` | 1 while an upstream of a list is up, 0 while it is down |
| `titer_backend_active{backend}` | connections open to each upstream |
| `titer_connections_ended_total{result}` | `bad-proxy-header`, `no-upstream`, `no-destination`, `resolve-failed` |

An alert for a site with no server up: `sum(titer_backend_up{backend=~"10.0.0.1[12]:443"}) == 0`. titer never connects to one of its own listening ports on one of its own addresses: an `upstream` pointing back at titer is reset and logged as `loop`.

## Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| a site's HTTP requests land on the HTTPS port of its servers | a rule without `listener` holds for both listeners | each rule names its listener |
| `no-upstream` in the access log | no rule of the listener has an upstream for that name | a rule for the name; `titer --match 'listener https host NAME'` |
| the servers log titer's address | no `proxy_protocol` on the rule, or the server does not read the header | the rule and the server's setting (Client side) |
| the server answers garbage or closes at once | the rule sends the header to a server that does not expect it (or the other way round) | both sides alike: header on the rule and `proxy_protocol` on the server's port |
| every connection behind the load balancer is `bad-proxy-header` | the balancer sends no header, or sends it to another port | the balancer's `send-proxy-v2`; `proxy_protocol` only on its listener |
| `titer -t`: an sni listener "would be an open proxy" | it listens on a public address or on all addresses | a LAN address, or `open_proxy yes` when meant |
| sni: `loop` and "a name resolved to titer's own address" | titer's machine uses the DNS server that answers with titer's address | a resolver with the real addresses in its `/etc/resolv.conf`, or the names in `/etc/hosts` |
| an upstream is shown down | the health check fails | `log_level debug` names the reason; the server and the route to it |

## Undo

As root on the titer machine; afterwards the DNS records point at the servers again, and the servers' PROXY protocol settings are removed:

```sh lab router
systemctl disable --now titer
rm -f /etc/titer/sites.conf
```
