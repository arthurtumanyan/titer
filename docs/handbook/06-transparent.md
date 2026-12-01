# 6. Transparent proxying

<!-- handbook: part II, kind task -->

This chapter covers titer on a router with nftables, and for the programs of the computer it runs on (owner match).

## What it does and when to use it

The clients need no setting at all: they think they connect to the server. The firewall of the machine that routes their traffic redirects chosen ports (HTTP and HTTPS) to titer's listener; titer reads the name in the hello, applies the rules and connects to the address the client wanted (the kernel keeps it: `SO_ORIGINAL_DST`). This is the setup for a router or a gateway of a LAN, for phones, TVs and guests nobody configures, and for the programs of titer's own machine, whose connections an `output` rule sends to titer (all but titer's own, matched by its user).

The redirect is network address translation (`redirect`): the server sees the router's address, as it does with masquerade anyway. Chapter 7 keeps the client's address (TPROXY) and takes QUIC (UDP) too.

## Diagram

![On a router, a client's TCP connection to port 80 or 443 arrives on eth1, the nat prerouting chain of the table inet titer redirects it to titer's port 8443, titer reads the original destination and connects there, and the router masquerades towards the internet; on the titer machine itself, the nat output chain redirects the machine's own connections to titer's port 8444 except those of the user titer, so titer's own connections leave directly](../img/transparent-router.svg)

![A router redirects the client's TCP connection to titer, which connects to the original destination](../img/mode-transparent.svg)

## What is needed

- Linux with nftables (`nft`; every current distribution); the titer machine is the clients' router (their default gateway) for the router part.
- titer with its service (chapter 2), built with the feature firewall (`titer -V`; every package and the default build have it). Transparent listeners need no capability beyond the unit's; the firewall is loaded by `titer system apply`, which the packaged unit runs as root before titer starts (`ExecStartPre=+`).
- The router's NAT towards the internet as before (unchanged).

## Files

titer.conf: a listener for the LAN's redirected connections and one for the machine's own programs, each with a name the rules and the access log use. As root on the router:

```sh lab router
mkdir -p /etc/titer /var/log/titer
cat > /etc/titer/rules.conf <<'EOF'
# The first matching rule decides. Test a rule with:  titer -c /etc/titer/titer.conf --match "host NAME"
host .tiktok.com,.tiktokcdn.com    -> deny
# the machine's own programs: no plain HTTP (an old updater, a script)
listener local,local6 proto http   -> deny
*                                  -> allow
EOF
cat > /etc/titer/titer.conf <<'EOF'
# transparent proxy for the LAN behind eth1, and for this machine's own connections
listen 0.0.0.0:8443 transparent name=lan
listen [::]:8443 transparent name=lan6
listen 127.0.0.1:8444 transparent name=local
listen [::1]:8444 transparent name=local6
firewall yes
firewall_interfaces eth1
forwarding yes
rules rules.conf
default allow
hello_timeout 5s
idle_timeout 5m
max_connections_per_client 512
admin_socket /run/titer/titer.sock
admin 127.0.0.1:9180
admin_users none
access_log /var/log/titer/access.log
EOF
titer -t -c /etc/titer/titer.conf | grep valid
systemctl restart titer
titerctl changes | grep table
```
```
titer: configuration /etc/titer/titer.conf is valid: 4 listener(s), 3 rule(s) from 1 file(s)
   1. nftables table inet titer (titer /etc/titer/titer.conf, this boot)
```

`firewall yes` has the service load the redirects into the nftables table `inet titer` before titer starts and remove them after it stops, so that traffic goes directly again whenever titer is stopped (the clients never lose the internet because titer is down). The listeners on the LAN's addresses take the connections that arrive on `firewall_interfaces` (nat `prerouting`), those on a loopback address this machine's own programs' (nat `output`), except the connections of the user titer runs as: titer's own connections to the servers must not come back to it. A router that only serves its LAN leaves the loopback listeners out; a desktop that only filters itself has only those and needs no `firewall_interfaces` and no forwarding. Each change is recorded in the journal /var/lib/titer/changes.json with what was there before (`titerctl changes`; forwarding is listed as `sysctl net.ipv4.ip_forward 0 -> 1` when titer turned it on, and not at all when it was on already, as on this router); `titerctl undo` and the removal of the package take everything back (chapter 15). titer writes into no other table: a firewall of the machine's own (firewalld, a script) stays as it is. Root loads it only from a titer.conf of root's in a directory of root's, both not writable by others, below directories that are all root's and not writable by others (/ and /etc for /etc/titer): a titer.conf that titer's user owns and that says `firewall yes` stops the start. Root follows no link on the way to titer.conf in a directory others may write, opens nothing but a regular file, and in a directory it may not trust reads only a file of that directory's owner with one name.

| Value | Meaning | Here |
|---|---|---|
| `eth1` | the router's interface towards the clients (`ip -br addr`); `wlan*` names a prefix, `any` every interface | |
| `firewall_ports 80 443` | the ports taken (the default); other TCP (mail, SSH) passes as before. A port of another TLS protocol (993, 8443) may be added: titer decides it by its SNI | |
| `:8443`, `:8444` | titer's ports for the LAN and for this machine | |
| `forwarding yes` | IPv4 and IPv6 forwarding for the clients (`ipv4` for one family); the value before is recorded and restored by `titerctl undo` | |
| `max_connections_per_client 512` | one client cannot take every place (default: no limit per client; `max_connections` 65536 in all) | |
| `hello_timeout 5s` | how long titer waits for the first bytes; a protocol where the server speaks first (SSH, SMTP on 80) is then decided without a name | |

The redirects leave alone the connections to the router's own addresses (a web interface, titer's admin endpoint) and, from this machine, those to itself (`oifname != "lo"`). `0.0.0.0:8443` and `[::]:8443` are separate IPv4 and IPv6 sockets; `*:8443` would be one socket for both. A router usually also does NAT for the clients (`masquerade` on the internet interface); that stays as it is: titer's own connections leave from the router's address like any other.

**The ruleset alone**, for a router whose firewall is managed otherwise (firewalld, a script of its own), with `firewall no`: `titer system show -c /etc/titer/titer.conf` prints the commands and the ruleset that `firewall yes` would load, without changing anything. The redirect itself is one rule, loaded with `nft -f titer.nft` (`iifname "lan0"` before `tcp dport` limits it to one interface):

```nft titer-integ
table inet titer {
  chain prerouting {
    type nat hook prerouting priority dstnat;
    tcp dport { 80, 443 } redirect to :8443
  }
}
```

(The integration test of transparent listeners loads exactly this block, tests/integ/test_transparent.py.) With iptables instead of nftables, the same two redirects (Checks runs them), and the same with ip6tables:

```sh
iptables -t nat -A PREROUTING -i eth1 -p tcp -m multiport --dports 80,443 -j REDIRECT --to-ports 8443
iptables -t nat -A OUTPUT ! -o lo -p tcp -m owner ! --uid-owner titer -m multiport --dports 80,443 -j REDIRECT --to-ports 8444
```

Traffic that the router itself originates must never reach titer's LAN listener: titer's own connections would loop. titer detects that case and refuses such a connection (`loop` in the access log, and the warning `refusing a connection to ...: that is titer itself, it would loop`). A destination is titer's own when it is one of the machine's addresses; with `net.ipv4.ip_nonlocal_bind=1` (or the IPv6 one) an address counts as the machine's when it is loopback or the route to it uses it as its source.

## Client side

Nothing: the clients keep their settings, with the router as their default gateway (DHCP gives it). Proxy settings of chapters 3 to 5 are removed (a browser that sends proxy requests to a transparent port gets `loop`). On this machine, browsers and programs need nothing either.

Browsers that use HTTP/3 reach some sites over UDP port 443, which this setup does not redirect: a browser that learned HTTP/3 for a site (from an `Alt-Svc` answer, a DNS HTTPS record or an earlier visit elsewhere) reaches it past titer's rules, also a refused one (Checks: Chrome made to use QUIC loads the refused site). UDP port 443 is dropped on the router, or chapter 7's quic listener decides QUIC as well.

## Checks

From a client of the LAN, without any proxy setting: an HTTPS and an HTTP site, the refused one (curl gets the TLS alert: `000`):

```sh lab client
curl -sS -o /dev/null -w '%{http_code}\n' https://www.example.com/
curl -s -o /dev/null -w '%{http_code}\n' https://www.tiktok.com/ || true
curl -sS -o /dev/null -w '%{http_code}\n' http://www.example.com/
```
```
200
000
200
```

As an ordinary user of the titer machine itself: HTTPS passes, the refused site and plain HTTP (rule 2 of the local listener) do not:

```sh lab local
curl -sS -o /dev/null -w '%{http_code}\n' https://www.example.com/
curl -s -o /dev/null -w '%{http_code}\n' https://www.tiktok.com/ || true
curl -s -o /dev/null -w '%{http_code}\n' http://www.example.com/
```
```
200
000
403
```

On the router, the lines of each listener (the client's connections on `lan`, the machine's own on `local`):

```sh lab router
awk '{ print $2, $5, $6, $7, $8 }' /var/log/titer/access.log | sort | uniq -c
nft list chain inet titer nat_prerouting | grep -c redirect
```
```
      1 lan www.example.com http rule=3 ok
      1 lan www.example.com tls rule=3 ok
      1 lan www.tiktok.com tls rule=1 denied
      1 local www.example.com http rule=2 denied
      1 local www.example.com tls rule=3 ok
      1 local www.tiktok.com tls rule=1 denied
2
```

A browser of the LAN without a setting (Chrome shows `ERR_SSL_PROTOCOL_ERROR` for the refused site, Firefox "Secure Connection Failed" with `SSL_ERROR_ACCESS_DENIED_ALERT`; chapter 11 has the other ways to refuse):

```sh lab client needs=chrome
google-chrome --headless=new --dump-dom https://www.example.com/ 2> /dev/null | grep -o 'hello from'
google-chrome --headless=new --dump-dom https://www.tiktok.com/ 2>&1 | grep -o 'ERR_[A-Z_]*' | sort -u
```
```
hello from
ERR_SSL_PROTOCOL_ERROR
```

HTTP/3 passes this setup: Chrome forced onto QUIC for the refused site (as a browser that learned HTTP/3 for it does by itself) loads it over UDP, which no rule sees (the lab's HTTP/3 server answers with the name, its address and port, and the client it sees):

```sh lab client needs=chrome,py:aioquic
google-chrome --headless=new --enable-quic --origin-to-force-quic-on=www.tiktok.com:443 \
    --dump-dom https://www.tiktok.com/ 2> /dev/null | grep -o 'www.tiktok.com [0-9.]* 443 [0-9.]*'
```
```
www.tiktok.com 10.0.0.12 443 192.168.1.20
```

Stopping titer removes the redirect (the unit's `ExecStopPost=+`, `titer system undo --stop`), and the clients go directly; forwarding stays on, so that they keep their route. Starting it puts the redirect back:

```sh lab router
systemctl stop titer
nft list table inet titer > /dev/null 2>&1 || echo 'no titer table: traffic goes directly'
sysctl -n net.ipv4.ip_forward
systemctl start titer
nft list table inet titer | grep -c redirect
```
```
no titer table: traffic goes directly
1
2
```

The iptables form of the redirects, for a machine whose firewall is iptables, with `firewall no` in place of the nftables table: a client's HTTPS and the machine's own reach titer as before (the counters of the two rules count one packet each):

```sh lab router
sed -i 's/^firewall yes$/firewall no/' /etc/titer/titer.conf
systemctl restart titer
iptables -t nat -A PREROUTING -i eth1 -p tcp -m multiport --dports 80,443 -j REDIRECT --to-ports 8443
iptables -t nat -A OUTPUT ! -o lo -p tcp -m owner ! --uid-owner titer -m multiport --dports 80,443 -j REDIRECT --to-ports 8444
```

```sh lab local
curl -sS -o /dev/null -w 'this machine: %{http_code}\n' https://www.example.com/
```
```
this machine: 200
```

```sh lab client
curl -sS -o /dev/null -w 'a client: %{http_code}\n' https://www.example.com/
```
```
a client: 200
```

```sh lab router
iptables -t nat -L -v -n | awk '$3 == "REDIRECT" { print $1, $NF }'
iptables -t nat -F
sed -i 's/^firewall no$/firewall yes/' /etc/titer/titer.conf
systemctl restart titer
```
```
1 8443
1 8444
```

## Logs and Grafana

The access-log lines are those of chapter 3; the listener's name tells the LAN's connections from the machine's own, and the destination is the address the client wanted. A client that connects to titer's port directly (not redirected) is refused as a loop: titer reads its request (the line has the host and the protocol, and the rule that held), then does not connect to itself, and answers the plain HTTP request with 502 and the error page:

```sh lab client
curl -s -o /dev/null -w '%{http_code}\n' http://192.168.1.1:8443/ || true
```
```
502
```

```sh lab router
grep ' loop ' /var/log/titer/access.log | awk '{ print $2, $4, $5, $6, $7, $8 }'
journalctl -u titer | grep -o 'refusing a connection to [0-9.:]*: that is titer itself, it would loop' | sort -u
```
```
lan 192.168.1.1:8443 192.168.1.1 http rule=3 loop
refusing a connection to 192.168.1.1:8443: that is titer itself, it would loop
```

| Metric | Shows |
|---|---|
| `titer_connections_refused_total{reason}` | `loop`: connections addressed to titer itself; `limit`: over `max_connections` or `max_connections_per_client` |
| `titer_host_connections_total{host}` | finished connections per name: what the LAN uses |
| `titer_host_up_bytes_total{host}`, `titer_host_down_bytes_total{host}` | bytes per name, up and down |

The busiest names of the last hour, as the Grafana row "Hosts" shows them:

```promql
topk(20, sum by (host) (increase(titer_host_down_bytes_total[1h])))
```

A rising `rate(titer_connections_refused_total{reason="loop"}[5m]) > 0` after a firewall change means titer's own connections are redirected back to it.

## Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| the clients get no answer at all | the router does not forward, or `firewall_interfaces` is not the clients' interface | `forwarding yes`; `sysctl net.ipv4.ip_forward` (1); `ip -br addr`; `titerctl changes` |
| sites load, but nothing in the access log | the redirect is not loaded: `firewall yes` missing, a titer started without its service, or a titer built without the feature firewall | `titerctl changes`; `nft list table inet titer`; `titer -V`; titer's log warns `firewall yes, but titer system apply has not loaded the table inet titer` |
| the service does not start: `titer system apply` failed | nft is missing, or a policy rule or route of another program is in the way (chapter 7) | `journalctl -u titer`; `titer system show -c /etc/titer/titer.conf` |
| the service does not start: `titer system apply: sysctl net.ipv6.conf.all.forwarding=1: No such file or directory` | titer 1.0.0 with `forwarding yes` on a kernel whose IPv6 forwarding handler takes the number and leaves the newline (seen with Linux 6.12 on an ARM board) | a later titer; with 1.0.0, `forwarding ipv4` where IPv6 is not routed |
| the service does not start: `titer system apply: ... is not root's or is writable by others; it sets firewall or forwarding directives` | titer.conf (or /etc/titer) belongs to titer's user, or others may write it | `chown root:titer` and `chmod go-w` on /etc/titer and titer.conf, or the firewall directives out of that file |
| `firewall yes with a listener for the LAN: firewall_interfaces names ...` from `titer -t` | `firewall yes` with a listener on a LAN address | the clients' interfaces named, or `any` |
| the access log shows `loop` for every connection of this machine | titer's own connections are redirected: titer runs as another user than the `user` directive (or titer) names | `ps -o user= -C titer`; `meta skuid` in `titer system show` |
| `loop` for a browser | a proxy setting points at the transparent port | the setting removed, or the `proxy` port of chapter 4 |
| `no-destination` in the access log | the name resolved to `0.0.0.0` (a DNS blocklist answered) | as meant; titer does not connect there |
| `connect-timeout` after about 5 s | the server did not answer within `connect_timeout` | a longer `connect_timeout` |
| SSH or mail on port 80/443 hangs for 5 s, then works | the server speaks first; titer waits `hello_timeout` for a hello | a shorter `hello_timeout`, or the port left out of the redirect |
| a refused site loads in the browser, curl gets `000` | the browser reached it over HTTP/3 (UDP), which this setup does not redirect | chapter 7's quic listener, or UDP port 443 dropped on the router |

## Undo

As root on the router; stopping titer removes the redirect, so the clients go directly again, and `titerctl undo` takes back what the journal still holds (forwarding, to the value it had before):

```sh lab router
systemctl disable --now titer
titerctl undo
titerctl changes
```
```
no system changes recorded (/var/lib/titer/changes.json)
```

The removal of the package does the same (chapter 15).
